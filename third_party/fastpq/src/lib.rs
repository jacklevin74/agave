//! ML-DSA-44 and ML-DSA-87 verification from fastpq, vendored in `upstream/`
//! (see `README.md` for the source commit and how it is enabled).
//!
//! Only stateless verification is bound. The library also contains ML-KEM,
//! SHA-3, key generation and signing; nothing here exposes them.
//!
//! A call leaves the floating-point exception flags changed: all six set in
//! MXCSR on x86-64, FPSR cleared on AArch64. Rounding and the other modes are
//! restored. Rust code does not read these flags; C code in the same thread
//! that does must clear them itself.
//!
//! This crate is compiled only with the `fastpq` feature of `x1-mldsa-verify`,
//! which is its only intended user.
#![no_std]

use core::ffi::{c_int, c_uint};

pub const MLDSA44_PUBLIC_KEY_SIZE: usize = 1312;
pub const MLDSA44_SIGNATURE_SIZE: usize = 2420;
pub const MLDSA87_PUBLIC_KEY_SIZE: usize = 2592;
pub const MLDSA87_SIGNATURE_SIZE: usize = 4627;

unsafe extern "C" {
    fn fastpq_cpu() -> c_uint;
    fn fastpq_mldsa44_verify(
        cpu: c_uint,
        pk: *const u8,
        sig: *const u8,
        message: *const u8,
        len: usize,
        context: *const u8,
        context_len: usize,
    ) -> c_int;
    fn fastpq_mldsa87_verify(
        cpu: c_uint,
        pk: *const u8,
        sig: *const u8,
        message: *const u8,
        len: usize,
        context: *const u8,
        context_len: usize,
    ) -> c_int;
}

/// The code path to run (`upstream/include/fastpq.h`): the low byte names the
/// target, higher bits are flags. Safe code can only obtain values that this
/// processor supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpu(c_uint);

impl Cpu {
    /// Queries the processor. This takes microseconds: call it once and keep
    /// the result.
    pub fn detect() -> Self {
        // SAFETY: no arguments and no preconditions.
        Self(unsafe { fastpq_cpu() })
    }

    /// The same processor, running the portable C code.
    pub const fn portable(self) -> Self {
        Self(self.0 & !0xff)
    }

    /// The same processor and flags, running the target numbered `target`.
    ///
    /// # Safety
    ///
    /// The processor must support that target (`upstream/README.md`,
    /// "Targets"); otherwise verification executes illegal instructions.
    pub const unsafe fn with_target(self, target: u8) -> Self {
        Self((self.0 & !0xff) | target as c_uint)
    }

    /// The name of the target, as in `upstream/README.md`.
    pub const fn name(self) -> &'static str {
        match self.0 & 0xff {
            0 => "portable",
            1 => "avx2",
            2 => "avx512y",
            3 => "avx512",
            4 => "neon",
            5 => "sha3",
            6 => "apple",
            7 => "zen",
            8 => "v2",
            _ => "unknown",
        }
    }
}

macro_rules! verify {
    ($name:ident, $c_name:ident, $pk:ident, $sig:ident, $level:literal) => {
        #[doc = concat!("FIPS 204 `ML-DSA.Verify` for ", $level, " (pure ML-DSA).")]
        /// `false` for an invalid signature or a context over 255 bytes.
        pub fn $name(
            cpu: Cpu,
            public_key: &[u8; $pk],
            message: &[u8],
            context: &[u8],
            signature: &[u8; $sig],
        ) -> bool {
            // SAFETY: the key and the signature have the sizes the function
            // reads. Message and context are passed with their lengths, and C
            // `size_t` is `usize`. The function only reads them during the
            // call, does not dereference a pointer whose length is 0, keeps no
            // pointer and has no global state. `cpu` names a target this
            // processor supports (`Cpu`).
            let result = unsafe {
                $c_name(
                    cpu.0,
                    public_key.as_ptr(),
                    signature.as_ptr(),
                    message.as_ptr(),
                    message.len(),
                    context.as_ptr(),
                    context.len(),
                )
            };
            result == 1
        }
    };
}

verify!(
    verify_44,
    fastpq_mldsa44_verify,
    MLDSA44_PUBLIC_KEY_SIZE,
    MLDSA44_SIGNATURE_SIZE,
    "ML-DSA-44"
);
verify!(
    verify_87,
    fastpq_mldsa87_verify,
    MLDSA87_PUBLIC_KEY_SIZE,
    MLDSA87_SIGNATURE_SIZE,
    "ML-DSA-87"
);
