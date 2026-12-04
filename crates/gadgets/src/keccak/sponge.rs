//! Sponge construction: absorb, pad, squeeze.
//!
//! Two entry points, because the relation needs both:
//!
//! - [`keccak256_fixed`] hashes a buffer whose length is known at compile time.
//!   The commitment (226 bytes) and statement (285 bytes) preimages are this
//!   case, and it is much cheaper: padding lands at a fixed offset, so no
//!   selection logic is needed.
//! - [`keccak256_var`] hashes a bounded buffer with a **witnessed** length.
//!   Receipts and MPT nodes are this case, and it is the harder one.
//!
//! # Why the variable case is expensive
//!
//! ZoKrates' reference takes a compile-time `N` and absorbs unconditionally. A
//! witnessed length cannot do that: the circuit must run the maximum number of
//! permutations regardless, and select which output is the real one. So a
//! 300-byte receipt in a 2048-byte buffer still pays for 16 permutations.
//!
//! That is the single largest cost lever in the relation, and it is why spec
//! section 12.9's `MAX_RECEIPT_BYTES` and `MAX_MPT_NODE_BYTES` matter far more
//! than they look. Real ERC-20 receipts are often 200-400 bytes against a 2048
//! bound; measuring the real distribution before freezing those numbers is
//! worth more than any further backend comparison.
//!
//! # The padded tail is a soundness hazard
//!
//! For the variable case, every byte beyond the witnessed length must be
//! zero-constrained, and the padding must be applied at the witnessed length
//! rather than the buffer width. A prover controls those bytes. Spec 12.5.

use ark_ff::PrimeField;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::convert::ToBitsGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};

use super::permutation::{DirectPermutation, PermutationBackend, State};
use super::{DELIM_KECCAK, RATE};
use crate::bytes::{assert_zero_outside, pack_bytes_16, prefix_mask_exact, to_fields};

/// A byte as 8 boolean signals, least-significant bit first.
///
/// `UInt8` is literally this in arkworks, so [`to_byte`] is free: it reads the
/// existing bit decomposition rather than allocating or range-checking.
pub type Byte<F> = [Boolean<F>; 8];

/// A `UInt8` as sponge bytes. Emits no constraints.
pub fn to_byte<F: PrimeField>(b: &UInt8<F>) -> Result<Byte<F>, SynthesisError> {
    let bits = b.to_bits_le()?;
    Ok(core::array::from_fn(|i| bits[i].clone()))
}

/// A buffer of `UInt8` as sponge bytes.
pub fn to_bytes<F: PrimeField>(buf: &[UInt8<F>]) -> Result<Vec<Byte<F>>, SynthesisError> {
    buf.iter().map(to_byte).collect()
}

fn empty_state<F: PrimeField>() -> State<F> {
    core::array::from_fn(|_| core::array::from_fn(|_| Boolean::FALSE))
}

/// XOR a rate-sized block of bytes into the state.
///
/// Lane `i` covers bytes `8i..8i+8`; within a lane, byte `j` occupies bits
/// `8j..8j+8` little-endian. That convention is what removes ZoKrates'
/// explicit `swap_u64` calls: with a bit array, the byte order is an indexing
/// choice rather than a computation.
fn absorb_block<F: PrimeField>(st: &mut State<F>, block: &[Byte<F>]) -> Result<(), SynthesisError> {
    debug_assert!(block.len() <= RATE);
    for (byte_idx, byte) in block.iter().enumerate() {
        let lane = byte_idx / 8;
        let within = byte_idx % 8;
        for (bit, value) in byte.iter().enumerate() {
            let pos = within * 8 + bit;
            st[lane][pos] = st[lane][pos].clone() ^ value;
        }
    }
    Ok(())
}

/// Read the first 32 bytes of the state as the digest.
fn squeeze_256<F: PrimeField>(st: &State<F>) -> [Byte<F>; 32] {
    core::array::from_fn(|byte_idx| {
        let lane = byte_idx / 8;
        let within = byte_idx % 8;
        core::array::from_fn(|bit| st[lane][within * 8 + bit].clone())
    })
}

/// Keccak-256 over a buffer whose length is fixed at compile time.
///
/// Used for the commitment and statement preimages. Padding lands at a known
/// offset, so this needs no selection logic and costs exactly
/// `ceil((len + 1) / RATE)` permutations.
pub fn keccak256_fixed<F: PrimeField>(input: &[Byte<F>]) -> Result<[Byte<F>; 32], SynthesisError> {
    keccak256_fixed_with(input, &mut DirectPermutation)
}

pub fn keccak256_fixed_with<F: PrimeField, B: PermutationBackend<F>>(
    input: &[Byte<F>],
    backend: &mut B,
) -> Result<[Byte<F>; 32], SynthesisError> {
    let mut st = empty_state::<F>();

    let full_blocks = input.len() / RATE;
    for b in 0..full_blocks {
        absorb_block(&mut st, &input[b * RATE..(b + 1) * RATE])?;
        st = backend.permute(st)?;
    }

    // Final partial block, with padding. The delimiter goes at the first free
    // byte and 0x80 into the last byte of the rate; when the remainder is
    // exactly RATE-1 these coincide and the byte is 0x81.
    let rem = &input[full_blocks * RATE..];
    let mut last: Vec<Byte<F>> = rem.to_vec();
    let mut pad = vec![0u8; RATE - rem.len()];
    pad[0] = DELIM_KECCAK;
    let plen = pad.len();
    pad[plen - 1] |= 0x80;
    for byte in pad {
        last.push(core::array::from_fn(|bit| {
            Boolean::constant((byte >> bit) & 1 == 1)
        }));
    }
    absorb_block(&mut st, &last)?;
    st = backend.permute(st)?;

    Ok(squeeze_256(&st))
}

/// Keccak-256 over a bounded buffer with a witnessed length.
///
/// `buf` is `MAX` bytes wide; only the first `len` are real. The tail is
/// zero-constrained here, so callers need not do it separately.
///
/// # Cost
///
/// Runs `ceil((MAX + 1) / RATE)` permutations unconditionally, because the
/// circuit cannot branch on a witness. Around the permutations it costs about
/// five constraints per buffer byte: the prefix mask (two), the zero tail
/// (one), and placing the delimiter (two).
///
/// # Construction
///
/// 1. Zero-constrain the tail (spec 12.5), so padded bytes cannot contribute.
/// 2. Build the padded message in-circuit. Because the tail is zero, the
///    message is the buffer itself with `DELIM_KECCAK` XORed in at index `len`
///    and `0x80` at the last byte of the final rate block; only bit 0 of each
///    byte and bit 7 of each block end ever differ from the buffer.
/// 3. Absorb every block and permute, retaining the state after each.
/// 4. Select the digest of the state following the block that contains the
///    padding.
///
/// Step 4 selects by the length-derived final block, which the prover does not
/// choose. Squeezing is a projection, so selecting the 256 digest bits of each
/// candidate state is the same as squeezing the selected state.
///
/// # Length
///
/// `len <= MAX` and the zero tail are enforced unconditionally. A slot whose
/// digest is ignored (an inactive trie level) must therefore still present a
/// zero buffer and zero length, which `alloc_bounded` of an empty value does.
pub fn keccak256_var<F: PrimeField>(
    buf: &[UInt8<F>],
    len: &FpVar<F>,
) -> Result<[Byte<F>; 32], SynthesisError> {
    keccak256_var_with(buf, len, &mut DirectPermutation)
}

pub fn keccak256_var_with<F: PrimeField, B: PermutationBackend<F>>(
    buf: &[UInt8<F>],
    len: &FpVar<F>,
    backend: &mut B,
) -> Result<[Byte<F>; 32], SynthesisError> {
    let max = buf.len();
    let max_blocks = max / RATE + 1;
    let padded_len = max_blocks * RATE;

    // 1. sel[i] = [i < len], and nothing past len.
    let mut sel = prefix_mask_exact(len, max)?;
    assert_zero_outside(&to_fields(buf)?, &sel)?;
    sel.resize(padded_len, Boolean::FALSE);

    // 2. Padded message.
    let mut message = Vec::with_capacity(padded_len);
    for i in 0..padded_len {
        let mut byte: Byte<F> = match buf.get(i) {
            Some(b) => to_byte(b)?,
            None => core::array::from_fn(|_| Boolean::FALSE),
        };
        // The delimiter sits at the mask's falling edge.
        let is_delim = match i {
            0 => !sel[0].clone(),
            _ => sel[i - 1].clone() & !sel[i].clone(),
        };
        byte[0] = byte[0].clone() ^ is_delim;

        // The last byte of a block takes 0x80 when this is the first block end
        // at which the padding has started.
        if (i + 1) % RATE == 0 {
            let started = !sel[i].clone();
            let in_final_block = match i.checked_sub(RATE) {
                Some(prev) => started & sel[prev].clone(),
                None => started,
            };
            byte[7] = byte[7].clone() ^ in_final_block;
        }
        message.push(byte);
    }

    // 3. Absorb every block, retaining each digest.
    let mut st = empty_state::<F>();
    let mut digests = Vec::with_capacity(max_blocks);
    for b in 0..max_blocks {
        absorb_block(&mut st, &message[b * RATE..(b + 1) * RATE])?;
        st = backend.permute(st)?;
        digests.push(squeeze_256(&st));
    }

    // 4. Block b is final iff the padding started within it: sel is false at
    // its end and true at the previous block end (or b == 0).
    let mut chosen = digests[max_blocks - 1].clone();
    for b in (0..max_blocks - 1).rev() {
        let end = (b + 1) * RATE - 1;
        let started = !sel[end].clone();
        let is_final = if b == 0 {
            started
        } else {
            started & sel[b * RATE - 1].clone()
        };
        for (out, bits) in chosen.iter_mut().zip(digests[b].iter()) {
            for (o, bit) in out.iter_mut().zip(bits.iter()) {
                *o = is_final.select(bit, o)?;
            }
        }
    }

    Ok(chosen)
}

/// Keccak-256 of a private message that pads to exactly `blocks` rate blocks,
/// witnessed as the rate half of each permutation input.
///
/// [`keccak256_var`] allocates every message bit and XORs it into the state,
/// two constraints per bit past the first block, then masks every byte and
/// selects across every block end. Here the absorbed state bits are the
/// witness, one constraint each, and a message byte costs its eight XORs only
/// when [`Self::byte`] reads it. The length is private but confined to
/// `(blocks - 1) * RATE..blocks * RATE`, so the final block is fixed and only
/// its padding is checked, about four constraints per byte.
/// [`Self::new_spanning`] widens that to the last two blocks.
pub struct AbsorbedMessage<F: PrimeField> {
    /// Each permutation's input state.
    inputs: Vec<State<F>>,
    /// The state each block was absorbed into; all zero for the first.
    before: Vec<State<F>>,
    /// The digest after the last block.
    digest: [Byte<F>; 32],
    /// For a spanning message: whether it ends one block early, and the
    /// digest in that case.
    early: Option<(Boolean<F>, [Byte<F>; 32])>,
}

impl<F: PrimeField> AbsorbedMessage<F> {
    /// Hashes `message` in exactly `blocks` permutations. A message shorter
    /// than `(blocks - 1) * RATE` leaves the system unsatisfied.
    pub fn new<B: PermutationBackend<F>>(
        cs: ConstraintSystemRef<F>,
        message: &[u8],
        blocks: usize,
        backend: &mut B,
    ) -> Result<Self, SynthesisError> {
        assert!(message.len() < blocks * RATE, "message exceeds {blocks} blocks");
        let mut padded = message.to_vec();
        padded.resize(blocks * RATE, 0);
        padded[message.len()] ^= DELIM_KECCAK;
        padded[blocks * RATE - 1] ^= 0x80;
        let tail = F::from(message.len() as u64) - F::from(((blocks - 1) * RATE) as u64);
        Self::absorb(cs, &padded, tail, backend)
    }

    /// Hashes `message` ending in either of the last two of `blocks` blocks.
    /// All `blocks` permutations run; a message ending one block early takes
    /// its digest from the state before the last. A message shorter than
    /// `(blocks - 2) * RATE` leaves the system unsatisfied.
    ///
    /// When the message ends early, [`Self::byte`] past it reads unconstrained
    /// witness bits.
    pub fn new_spanning<B: PermutationBackend<F>>(
        cs: ConstraintSystemRef<F>,
        message: &[u8],
        blocks: usize,
        backend: &mut B,
    ) -> Result<Self, SynthesisError> {
        assert!(blocks >= 2, "spanning needs two candidate final blocks");
        assert!(
            message.len() < blocks * RATE,
            "message exceeds {blocks} blocks"
        );
        let early = message.len() < (blocks - 1) * RATE;
        let last = if early { blocks - 1 } else { blocks };
        let mut padded = message.to_vec();
        padded.resize(blocks * RATE, 0);
        padded[message.len()] ^= DELIM_KECCAK;
        padded[last * RATE - 1] ^= 0x80;
        let tail = F::from(message.len() as u64) - F::from(((last - 1) * RATE) as u64);
        Self::absorb_spanning(cs, &padded, tail, early, backend)
    }

    /// Absorbs `padded` as given and checks it is a message ending `tail`
    /// bytes into the second-to-last block if `early`, else the last.
    fn absorb_spanning<B: PermutationBackend<F>>(
        cs: ConstraintSystemRef<F>,
        padded: &[u8],
        tail: F,
        early: bool,
        backend: &mut B,
    ) -> Result<Self, SynthesisError> {
        let early = Boolean::new_witness(cs.clone(), || Ok(early))?;
        let mut hash = Self::absorb_blocks(&cs, padded, backend)?;
        let short = squeeze_256(&hash.before[hash.inputs.len() - 1]);
        hash.early = Some((early, short));
        hash.enforce_padding(&Self::tail_mask(&cs, tail)?)?;
        Ok(hash)
    }

    /// Absorbs `padded` as given and checks it is a message ending `tail`
    /// bytes into the final block, padded.
    fn absorb<B: PermutationBackend<F>>(
        cs: ConstraintSystemRef<F>,
        padded: &[u8],
        tail: F,
        backend: &mut B,
    ) -> Result<Self, SynthesisError> {
        let hash = Self::absorb_blocks(&cs, padded, backend)?;
        hash.enforce_padding(&Self::tail_mask(&cs, tail)?)?;
        Ok(hash)
    }

    /// Witnesses each block of `padded` into the state and permutes.
    fn absorb_blocks<B: PermutationBackend<F>>(
        cs: &ConstraintSystemRef<F>,
        padded: &[u8],
        backend: &mut B,
    ) -> Result<Self, SynthesisError> {
        let blocks = padded.len() / RATE;
        let mut st = empty_state::<F>();
        let mut inputs = Vec::with_capacity(blocks);
        let mut before = Vec::with_capacity(blocks);
        for block in padded.chunks_exact(RATE) {
            let mut input = st.clone();
            for (i, &byte) in block.iter().enumerate() {
                for bit in 0..8 {
                    let (lane, pos) = (i / 8, (i % 8) * 8 + bit);
                    let prev = st[lane][pos].clone();
                    input[lane][pos] = Boolean::new_witness(cs.clone(), || {
                        Ok(((byte >> bit) & 1 == 1) ^ prev.value()?)
                    })?;
                }
            }
            before.push(st);
            st = backend.permute(input.clone())?;
            inputs.push(input);
        }
        Ok(Self {
            digest: squeeze_256(&st),
            inputs,
            before,
            early: None,
        })
    }

    /// `[j < tail]` for each byte of a final block. The last byte is never
    /// message, so the mask stops one short.
    fn tail_mask(cs: &ConstraintSystemRef<F>, tail: F) -> Result<Vec<Boolean<F>>, SynthesisError> {
        prefix_mask_exact(&FpVar::new_witness(cs.clone(), || Ok(tail))?, RATE - 1)
    }

    /// Requires the final block from the mask's falling edge on to be the
    /// padding: the delimiter at the edge, `0x80` in the last byte, zero
    /// elsewhere. For a spanning message the final block is chosen by
    /// `early`, which costs two selections per byte and leaves the other
    /// candidate unchecked.
    fn enforce_padding(&self, sel: &[Boolean<F>]) -> Result<(), SynthesisError> {
        let kept = |j: usize| sel.get(j).map_or(FpVar::zero(), |s| FpVar::from(s.clone()));
        let last = self.inputs.len() - 1;
        for j in 0..RATE {
            let past = FpVar::one() - kept(j);
            // The mask is a prefix, so its falling edge is linear.
            let delim = match j {
                0 => past.clone(),
                _ => kept(j - 1) - kept(j),
            };
            let (mut diff, mut prior0) = self.padding_byte(last, j);
            if let Some((early, _)) = &self.early {
                let (early_diff, early_prior0) = self.padding_byte(last - 1, j);
                diff = early.select(&early_diff, &diff)?;
                prior0 = early.select(&early_prior0, &prior0)?;
            }
            // At the delimiter bit 0 flips instead: absorbed minus prior is
            // `1 - 2 * prior`, which no combination of the higher bits forms.
            let flip = &delim - (&delim * &prior0).double()?;
            past.mul_equals(&diff, &flip)?;
        }
        Ok(())
    }

    /// For byte `j` of block `block`: a linear form that is zero exactly when
    /// the absorbed byte is the prior state XOR its padding, and the prior
    /// state's bit 0.
    fn padding_byte(&self, block: usize, j: usize) -> (FpVar<F>, FpVar<F>) {
        let (absorbed, prior) = (&self.inputs[block], &self.before[block]);
        let pad = if j == RATE - 1 { 0x80u8 } else { 0 };
        let (lane, at) = (j / 8, (j % 8) * 8);
        let mut diff = FpVar::zero();
        for k in 0..8 {
            let bit = prior[lane][at + k].clone();
            let want = if (pad >> k) & 1 == 1 { !bit } else { bit };
            diff += (FpVar::from(absorbed[lane][at + k].clone()) - FpVar::from(want))
                * F::from(1u64 << k);
        }
        (diff, FpVar::from(prior[lane][at].clone()))
    }

    /// The digest as two 128-bit halves, high first. A spanning message
    /// selects between its two candidate digests after packing, two
    /// constraints rather than one per bit.
    pub fn digest_halves(&self) -> Result<[FpVar<F>; 2], SynthesisError> {
        let pack = |digest: &[Byte<F>; 32]| -> Result<[FpVar<F>; 2], SynthesisError> {
            let bytes: Vec<_> = digest.iter().map(|b| UInt8::from_bits_le(b)).collect();
            Ok([pack_bytes_16(&bytes[..16])?, pack_bytes_16(&bytes[16..])?])
        };
        let mut halves = pack(&self.digest)?;
        if let Some((early, short)) = &self.early {
            for (half, short) in halves.iter_mut().zip(pack(short)?) {
                *half = early.select(&short, half)?;
            }
        }
        Ok(halves)
    }

    /// Message byte `i`: free in the first block, eight constraints after.
    pub fn byte(&self, i: usize) -> UInt8<F> {
        let (block, within) = (i / RATE, i % RATE);
        let (lane, at) = (within / 8, (within % 8) * 8);
        let bits: Vec<_> = (0..8)
            .map(|k| self.inputs[block][lane][at + k].clone() ^ &self.before[block][lane][at + k])
            .collect();
        UInt8::from_bits_le(&bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use ark_r1cs_std::alloc::AllocVar;
    use ark_r1cs_std::fields::fp::FpVar;
    use ark_r1cs_std::GR1CSVar;
    use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};

    fn alloc_bytes(cs: ConstraintSystemRef<Fr>, data: &[u8]) -> Vec<Byte<Fr>> {
        data.iter()
            .map(|&b| {
                core::array::from_fn(|bit| {
                    Boolean::new_witness(cs.clone(), || Ok((b >> bit) & 1 == 1)).unwrap()
                })
            })
            .collect()
    }

    fn read_digest(d: &[Byte<Fr>; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in d.iter().enumerate() {
            for (bit, b) in byte.iter().enumerate() {
                if b.value().unwrap() {
                    out[i] |= 1 << bit;
                }
            }
        }
        out
    }

    /// Every case checks against the native reference, never against itself.
    fn check(data: &[u8]) {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let input = alloc_bytes(cs.clone(), data);
        let digest = keccak256_fixed(&input).unwrap();
        assert_eq!(
            read_digest(&digest),
            mirage_encoding::keccak256(data),
            "digest mismatch for {} byte input",
            data.len()
        );
        assert!(
            cs.is_satisfied().unwrap(),
            "unsatisfied for len {}",
            data.len()
        );
    }

    #[test]
    fn empty_input() {
        check(b"");
    }

    #[test]
    fn short_input() {
        check(b"abc");
    }

    #[test]
    fn transfer_signature() {
        // The topic-0 preimage the relation actually needs.
        check(b"Transfer(address,address,uint256)");
    }

    #[test]
    fn block_boundaries() {
        // 135 puts delimiter and 0x80 in the same byte; 136 forces a second
        // block that is pure padding; 137 starts a real second block.
        for len in [134usize, 135, 136, 137, 271, 272, 273] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            check(&data);
        }
    }

    #[test]
    fn commitment_preimage_length() {
        check(&vec![0xab; mirage_encoding::commitment::PREIMAGE_LEN]);
    }

    #[test]
    fn statement_preimage_length() {
        check(&vec![0xcd; mirage_encoding::statement::PREIMAGE_LEN]);
    }

    /// Variable-length: hash `data` inside a `max`-byte buffer and check the
    /// digest against the native reference.
    fn check_var(data: &[u8], max: usize) {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let buf = crate::bytes::alloc_bounded(cs.clone(), data, max).unwrap();
        let len = FpVar::new_witness(cs.clone(), || Ok(Fr::from(data.len() as u64))).unwrap();
        let digest = keccak256_var(&buf, &len).unwrap();
        assert_eq!(
            read_digest(&digest),
            mirage_encoding::keccak256(data),
            "digest mismatch: len {} in {} byte buffer",
            data.len(),
            max
        );
        assert!(
            cs.is_satisfied().unwrap(),
            "unsatisfied: len {} in {} byte buffer",
            data.len(),
            max
        );
    }

    #[test]
    fn var_matches_native_at_boundaries() {
        // The lengths where block selection or padding placement changes.
        // Cheap enough to run on every `cargo test`.
        let max = 2 * RATE;
        for len in [0usize, 1, 134, 135, 136, 137, 270, 271, 272] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            check_var(&data, max);
        }
    }

    /// Every length in a two-block buffer, exercising each block-selection
    /// branch and both padding placements.
    ///
    /// Ignored by default: ~11 minutes in debug, and a suite that slow gets
    /// skipped, which defeats the point. Run it after any change to the
    /// padding or state-selection logic:
    ///
    /// ```sh
    /// cargo test -p mirage-gadgets --release -- --ignored
    /// ```
    #[test]
    #[ignore = "exhaustive; run explicitly after touching padding or selection"]
    fn var_matches_native_across_every_length() {
        let max = 2 * RATE;
        for len in 0..=max {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            check_var(&data, max);
        }
    }

    #[test]
    fn var_matches_native_in_a_large_buffer() {
        // A short message in a wide buffer: the case the relation actually
        // hits, where most permutations are over padding.
        for len in [0usize, 1, 100, 135, 136, 137, 300] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            check_var(&data, 512);
        }
    }

    #[test]
    fn var_agrees_with_fixed() {
        // The two entry points must not disagree.
        let data: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();

        let cs = ConstraintSystem::<Fr>::new_ref();
        let fixed_in = alloc_bytes(cs.clone(), &data);
        let fixed = read_digest(&keccak256_fixed(&fixed_in).unwrap());

        let cs2 = ConstraintSystem::<Fr>::new_ref();
        let buf = crate::bytes::alloc_bounded(cs2.clone(), &data, 512).unwrap();
        let len = FpVar::new_witness(cs2.clone(), || Ok(Fr::from(data.len() as u64))).unwrap();
        let var = read_digest(&keccak256_var(&buf, &len).unwrap());

        assert_eq!(fixed, var);
    }

    #[test]
    fn var_rejects_a_dirty_tail() {
        // A prover claims a short length but leaves nonzero bytes past it,
        // hoping they feed the sponge. assert_zero_tail must reject.
        let cs = ConstraintSystem::<Fr>::new_ref();
        let mut data = vec![0xaa; 8];
        data.resize(64, 0);
        data[20] = 0xff; // past the claimed length
        let buf = crate::bytes::alloc_bounded(cs.clone(), &data, 64).unwrap();
        let len = FpVar::new_witness(cs.clone(), || Ok(Fr::from(8u64))).unwrap();
        let _ = keccak256_var(&buf, &len).unwrap();
        assert!(!cs.is_satisfied().unwrap(), "dirty tail accepted");
    }

    #[test]
    fn var_cost() {
        for max in [256usize, 512] {
            let cs = ConstraintSystem::<Fr>::new_ref();
            let buf = crate::bytes::alloc_bounded(cs.clone(), &[0u8; 8], max).unwrap();
            let len = FpVar::new_witness(cs.clone(), || Ok(Fr::from(8u64))).unwrap();
            let before = cs.num_constraints();
            let _ = keccak256_var(&buf, &len).unwrap();
            let cost = cs.num_constraints() - before;
            let blocks = max / RATE + 1;
            println!("keccak_var over {max} bytes ({blocks} blocks): {cost} constraints");
        }
    }

    #[test]
    fn cost_per_block() {
        for (len, blocks) in [(100usize, 1usize), (200, 2), (400, 3)] {
            let cs = ConstraintSystem::<Fr>::new_ref();
            let input = alloc_bytes(cs.clone(), &vec![0u8; len]);
            let before = cs.num_constraints();
            let _ = keccak256_fixed(&input).unwrap();
            let cost = cs.num_constraints() - before;
            println!(
                "{len} bytes ({blocks} blocks): {cost} constraints, {} per block",
                cost / blocks
            );
        }
    }

    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 % 251) as u8 + 1).collect()
    }

    fn absorbed(data: &[u8], blocks: usize) -> (bool, [u8; 32], Vec<u8>) {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let hash = AbsorbedMessage::new(cs.clone(), data, blocks, &mut DirectPermutation).unwrap();
        let bytes = (0..data.len()).map(|i| hash.byte(i).value().unwrap()).collect();
        (cs.is_satisfied().unwrap(), read_digest(&hash.digest), bytes)
    }

    #[test]
    fn absorbed_matches_native_across_the_final_block() {
        // First and last lengths of the block, and the delimiter meeting 0x80.
        for len in [RATE, RATE + 1, 200, 2 * RATE - 2, 2 * RATE - 1] {
            let data = message(len);
            let (ok, digest, bytes) = absorbed(&data, 2);
            assert!(ok, "rejected a {len} byte message");
            assert_eq!(digest, mirage_encoding::keccak256(&data), "digest of {len} bytes");
            assert_eq!(bytes, data, "bytes read back from {len} bytes");
        }
    }

    #[test]
    fn absorbed_matches_native_in_five_blocks() {
        for len in [4 * RATE, 5 * RATE - 1] {
            let data = message(len);
            let (ok, digest, _) = absorbed(&data, 5);
            assert!(ok, "rejected a {len} byte message");
            assert_eq!(digest, mirage_encoding::keccak256(&data));
        }
    }

    /// A message that ends before the final block would hash in fewer blocks.
    #[test]
    fn absorbed_rejects_a_message_short_of_the_final_block() {
        assert!(!absorbed(&message(RATE - 1), 2).0, "accepted a one-block message");
    }

    fn forged(edit: impl FnOnce(&mut Vec<u8>, &mut u64)) -> bool {
        let len = RATE + 40;
        let mut padded = message(len);
        padded.resize(2 * RATE, 0);
        padded[len] ^= DELIM_KECCAK;
        padded[2 * RATE - 1] ^= 0x80;
        let mut tail = 40u64;
        edit(&mut padded, &mut tail);
        let cs = ConstraintSystem::<Fr>::new_ref();
        let _ = AbsorbedMessage::absorb(cs.clone(), &padded, Fr::from(tail), &mut DirectPermutation)
            .unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn absorbed_rejects_forged_padding() {
        assert!(forged(|_, _| {}), "rejected the genuine padding");
        assert!(!forged(|_, t| *t += 1), "accepted a length past the delimiter");
        assert!(!forged(|_, t| *t -= 1), "accepted a length before the last byte");
        assert!(!forged(|p, _| p[RATE + 41] = 0x01), "accepted a byte after the delimiter");
        assert!(!forged(|p, _| p[RATE + 40] ^= 0x02), "accepted a corrupted delimiter");
        assert!(!forged(|p, _| p[2 * RATE - 1] = 0), "accepted a missing final bit");
    }

    /// A digest as the two halves `digest_halves` packs it into.
    fn native_halves(digest: [u8; 32]) -> [Fr; 2] {
        let half = |b: &[u8]| {
            b.iter().fold(Fr::from(0u64), |acc, &x| {
                acc * Fr::from(256u64) + Fr::from(x)
            })
        };
        [half(&digest[..16]), half(&digest[16..])]
    }

    fn spanning(data: &[u8], blocks: usize) -> (bool, [Fr; 2], Vec<u8>) {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let hash = AbsorbedMessage::new_spanning(cs.clone(), data, blocks, &mut DirectPermutation)
            .unwrap();
        let halves = hash.digest_halves().unwrap().map(|h| h.value().unwrap());
        let read = data.len().min((blocks - 2) * RATE);
        let bytes = (0..read).map(|i| hash.byte(i).value().unwrap()).collect();
        (cs.is_satisfied().unwrap(), halves, bytes)
    }

    #[test]
    fn spanning_matches_native_ending_in_either_final_block() {
        // Both ends of each candidate block, the Prague and Amsterdam header
        // sizes, and the delimiter meeting 0x80 in each.
        for len in [4 * RATE, 643, 5 * RATE - 1, 5 * RATE, 690, 6 * RATE - 1] {
            let data = message(len);
            let (ok, halves, bytes) = spanning(&data, 6);
            assert!(ok, "rejected a {len} byte message");
            assert_eq!(
                halves,
                native_halves(mirage_encoding::keccak256(&data)),
                "digest of {len} bytes"
            );
            assert_eq!(
                bytes,
                data[..bytes.len()],
                "bytes read back from {len} bytes"
            );
        }
    }

    #[test]
    fn spanning_rejects_a_message_short_of_both_final_blocks() {
        assert!(
            !spanning(&message(4 * RATE - 1), 6).0,
            "accepted a four-block message"
        );
    }

    /// A `len`-byte message padded into three blocks, ending in the second
    /// block if `early`, with the edit applied before absorbing.
    fn forged_spanning(
        len: usize,
        early: bool,
        edit: impl FnOnce(&mut Vec<u8>, &mut i64, &mut bool),
    ) -> bool {
        let last = if early { 2 } else { 3 };
        let mut padded = message(len);
        padded.resize(3 * RATE, 0);
        padded[len] ^= DELIM_KECCAK;
        padded[last * RATE - 1] ^= 0x80;
        let mut tail = len as i64 - ((last - 1) * RATE) as i64;
        let mut claim = early;
        edit(&mut padded, &mut tail, &mut claim);
        let tail = if tail < 0 {
            -Fr::from(-tail as u64)
        } else {
            Fr::from(tail as u64)
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        let _ = AbsorbedMessage::absorb_spanning(
            cs.clone(),
            &padded,
            tail,
            claim,
            &mut DirectPermutation,
        )
        .unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn spanning_rejects_forged_padding_and_final_block() {
        for early in [true, false] {
            let len = if early { RATE + 40 } else { 2 * RATE + 40 };
            assert!(
                forged_spanning(len, early, |_, _, _| {}),
                "rejected genuine early={early}"
            );
            assert!(
                !forged_spanning(len, early, |_, _, c| *c = !*c),
                "accepted the wrong final block, early={early}"
            );
            assert!(
                !forged_spanning(len, early, |_, t, c| {
                    *c = !*c;
                    *t += if early { -(RATE as i64) } else { RATE as i64 };
                }),
                "accepted a shifted final block, early={early}"
            );
            assert!(
                !forged_spanning(len, early, |_, t, _| *t += 1),
                "accepted a long tail"
            );
            assert!(
                !forged_spanning(len, early, |p, _, _| p[len + 1] = 0x01),
                "accepted a byte after the delimiter, early={early}"
            );
        }
        // The early path leaves the last block free, but nothing earlier.
        assert!(forged_spanning(RATE + 40, true, |p, _, _| p
            [2 * RATE + 3] =
            0x55));
        assert!(!forged_spanning(RATE + 40, true, |p, _, _| p
            [2 * RATE - 1] =
            0));
    }

    #[test]
    fn absorbed_cost() {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let mut batch = Recorder;
        let _ = AbsorbedMessage::new(cs.clone(), &message(640), 5, &mut batch).unwrap();
        println!(
            "absorbed five-block message: {} constraints",
            cs.num_constraints()
        );
        let cs = ConstraintSystem::<Fr>::new_ref();
        let _ = AbsorbedMessage::new_spanning(cs.clone(), &message(640), 6, &mut batch).unwrap();
        println!(
            "spanning six-block message: {} constraints",
            cs.num_constraints()
        );
    }

    /// Allocates outputs without constraining them, as a batched backend does.
    struct Recorder;

    impl PermutationBackend<Fr> for Recorder {
        fn permute(&mut self, state: State<Fr>) -> Result<State<Fr>, SynthesisError> {
            let cs = state[0][0].cs();
            Ok(core::array::from_fn(|_| {
                core::array::from_fn(|_| Boolean::new_witness(cs.clone(), || Ok(false)).unwrap())
            }))
        }
    }
}
