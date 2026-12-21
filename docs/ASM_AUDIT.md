# Zenon x86-64-v3 Release Assembly & Micro-Architectural Audit

This document records the directly measured x86-64-v3 machine-code audit of Zenon's hot-path primitives across `zenon-core`, `zenon-worker` (AVX2 SIMD kernels), `zenon-storage`, `zenon-wal`, `zenon-topology`, `zenon-pool`, `zenon-transport`, `zenon-identity`, `zenon-tls`, and `zenon-backup` using `audit_asm.py`. (Initial baseline `simd_*` rows were measured prior to moving `simd.rs` from `zenon-sql` into `zenon-worker`, and initial `zenon-wire` baseline rows are retained verbatim for reference.)

---

## 1. Toolchain, Compiler Flags & Methodology

| Parameter | Value |
| :--- | :--- |
| **Compiler (`rustc`)** | `rustc 1.98.0 (88d9e12ae 2026-08-18)` |
| **Package Manager (`cargo`)** | `cargo 1.98.0 (797e8a9bc 2026-08-05)` |
| **Target ISA (`RUSTFLAGS`)** | `-C target-cpu=x86-64-v3` (enables SSE4.2, AVX2, BMI1/BMI2, FMA, MOVBE, POPCNT) |
| **Cargo Profile (`[profile.release]`)** | `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`, `debug = false` |
| **Auditor Script** | `velda-edge/.agent/skills/benchmark/scripts/audit_asm.py` |

### Reproduction Commands

Direct library crate emission:
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-core --lib --release -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-worker --lib --release -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-storage --lib --release -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-wire --lib --release -- --emit asm
```

**Note on `#[inline]` / `#[inline(always)]` / Generic Symbols (`(probe)` rows):**
In Rust library (`--lib`) builds, generic methods (`SpscRing<T>::try_push`, `SpscRing<T>::try_pop`) and `#[inline]`/`#[inline(always)]` functions (`crc32c`, `hash_partition_bucket`, `ZoneMap::may_match_eq_i64`, `BloomFilter64::may_contain_u64`, `seal_checksum`, `verify_checksum`, `PrebakedRowDesc::write_to`) are not emitted as standalone symbols in their defining crate's `.s` file. To audit their exact isolated x86-64-v3 codegen without modifying any Zenon source file, each was instantiated through a thin `#[inline(never)] #[unsafe(no_mangle)]` wrapper in an out-of-tree probe crate compiled with the identical `rustc 1.98.0`, `RUSTFLAGS="-C target-cpu=x86-64-v3"`, and `[profile.release]` flags (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`). Inlined production call sites in `zenon-storage` (`ColdPaxPage::encode_page`/`decode_page`) were cross-checked directly in `target/release/deps/zenon_storage-*.s`.

---

## 2. Directly Measured `audit_asm.py` Summary Table

Every row below matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- |
| `zenon-core` | `crc32c::crc32c_sse42` | 23 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (SSE4.2 `crc32q`/`crc32b`) |
| `zenon-core` | `crc32c` *(probe)* | 4 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **CHECK** (GOT tail-jump to `crc32c_sse42`) |
| `zenon-core` | `SpscRing::<u64>::try_push` *(probe)* | 25 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (0 `lock`) / **OPT** (bounds check) |
| `zenon-core` | `SpscRing::<u64>::try_pop` *(probe)* | 21 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (0 `lock`) / **OPT** (bounds check) |
| `zenon-core` | `hash_partition_bucket` *(probe)* | 30 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (bitmask, 0 `div`) |
| `zenon-core` | `ZoneMap::may_match_eq_i64` *(probe)* | 8 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (8 insns, branch-minimal) |
| `zenon-core` | `BloomFilter64::may_contain_u64` *(probe)* | 50 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (unrolled `btq`, lazy `h2`) |
| `zenon-sql` | `simd_filter_eq_i64` | 1 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **OPT** (1-insn `jmp` trampoline) |
| `zenon-sql` | `avx2_filter_eq_i64` | 57 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (`vpcmpeqq` mem-fused + `vmovmskpd`) |
| `zenon-sql` | `simd_filter_gt_i64` | 1 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **OPT** (1-insn `jmp` trampoline) |
| `zenon-sql` | `avx2_filter_gt_i64` | 58 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 | 0 / 0 | 0 | **PASS** (`vmovdqu` + `vpcmpgtq` + `vmovmskpd`) |
| `zenon-sql` | `simd_filter_between_i64` | 1 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **OPT** (1-insn `jmp` trampoline) |
| `zenon-sql` | `avx2_filter_between_i64` | 80 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 | 0 / 0 | 0 | **PASS** (dual `vpcmpgtq` + `vpor` + `vmovmskpd`) |
| `zenon-sql` | `simd_sum_i64` | 1 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **OPT** (1-insn `jmp` trampoline) |
| `zenon-sql` | `avx2_sum_i64` | 99 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 | 0 / 0 | 0 | **PASS** (`vpblendd` + `vpaddq` -> `i128`) |
| `zenon-sql` | `simd_min_max_i64` | 6 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **WARN** (non-tail `callq` + `push`/`pop`) |
| `zenon-sql` | `avx2_min_max_i64` | 77 | 0 | 0 | 0 | 0 | 0 / 0 | 1 / 2 | 0 / 0 | 0 | **PASS** (dual `vpcmpgtq` + `vpblendvb`) |
| `zenon-sql` | `simd_sum_f64` | 1 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **OPT** (1-insn `jmp` trampoline) |
| `zenon-sql` | `avx2_sum_f64` | 39 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (2x unrolled `vaddpd` mem-fused) |
| `zenon-storage` | `seal_checksum` *(probe)* | 18 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 2 | 0 | **CHECK** (2x GOT `callq *%r14` to `crc32c_sse42`) |
| `zenon-storage` | `verify_checksum` *(probe)* | 80 | 1 | 0 | 0 | 0 | 0 / 0 | 0 / 9 | 0 / 2 | 0 | **CHECK** (cold err `__rust_alloc`; 2x GOT `callq *%r13`) |
| `zenon-wire` | `PrebakedRowDesc::write_to` *(probe)* | 35 | 1 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **PASS** (1x `memcpy` fast path; 1 cold `reserve`) |
| `zenon-wire` | `encode_data_row` | 902 | 30 | 0 | 0 | 0 | 16 / 53 | 1 / 5 | 2 / 0 | 0 | **WARN** (29x `Vec` growth + 1x `fmt::write` + 69 spills) |

*Note on `audit_asm.py` counts:* `audit_asm.py` counts `0` explicit `syscall` instructions and `0` cold dealloc/drop calls across all 23 audited symbols above. For `avx2_filter_eq_i64` and `avx2_sum_f64`, aligned/unaligned vector move counts are `0 / 0` because LLVM fused the 256-bit memory loads directly into `vpcmpeqq (%rdi,%rsi,8), %ymm0, %ymm1` and `vaddpd (%rdi,%rax,8), %ymm0, %ymm0`.

---

## 3. Verified x86-64-v3 Instruction Excerpts

### 3.1 `zenon-core`: Hardware SSE4.2 `crc32c_sse42`

From `target/release/deps/zenon_core-*.s` (`zenon_core::crc32c::crc32c_sse42`):

```asm
.LBB11_2:
	crc32q	(%rsi,%rdi), %rax
	addq	$8, %rdi
	cmpq	%rdi, %rcx
	jne	.LBB11_2
.LBB11_3:
	testq	%rdx, %rdx
	je	.LBB11_6
	addq	%rcx, %rsi
	xorl	%ecx, %ecx
	.p2align	4
.LBB11_5:
	crc32b	(%rsi,%rcx), %eax
	incq	%rcx
	cmpq	%rcx, %rdx
	jne	.LBB11_5
```

- Confirmed: pure hardware SSE4.2 `crc32q` (8 bytes/iter) + `crc32b` remainder, 0 stack frame, 0 spills, 23 total instructions.

### 3.2 `zenon-core`: Lock-Free `SpscRing::<u64>::try_push` & `try_pop`

```asm
probe_spsc_try_push_u64:
	movq	64(%rdi), %rdx        # tail (Relaxed) — cache line 1 (+64B)
	movq	(%rdi), %rax          # head (Acquire) — cache line 0 (+0B), pure TSO movq
	movq	%rdx, %r8
	subq	%rax, %r8
	movq	128(%rdi), %rcx       # mask
	leaq	1(%rcx), %r9
	movl	$1, %eax
	cmpq	%r9, %r8
	jae	.LBB8_3
	andq	%rdx, %rcx
	movq	144(%rdi), %rax       # buf.len() — redundant bounds check!
	cmpq	%rax, %rcx
	jae	.LBB8_4               # -> panic_bounds_check
	movq	136(%rdi), %rax       # buf.as_ptr()
	movq	%rsi, (%rax,%rcx,8)   # slot write
	incq	%rdx
	movq	%rdx, 64(%rdi)        # tail (Release) — pure TSO movq
	xorl	%eax, %eax
.LBB8_3:
	movq	%rsi, %rdx
	retq

probe_spsc_try_pop_u64:
	movq	(%rdi), %rcx          # head (Relaxed) — cache line 0 (+0B)
	movq	64(%rdi), %rax        # tail (Acquire) — cache line 1 (+64B), pure TSO movq
	cmpq	%rax, %rcx
	jne	.LBB7_2
	xorl	%eax, %eax
	retq
.LBB7_2:
	movq	128(%rdi), %rax       # mask
	andq	%rcx, %rax
	movq	144(%rdi), %rsi       # buf.len() — redundant bounds check!
	cmpq	%rsi, %rax
	jae	.LBB7_5               # -> panic_bounds_check
	movq	136(%rdi), %rdx       # buf.as_ptr()
	movq	(%rdx,%rax,8), %rdx   # slot read
	incq	%rcx
	movq	%rcx, (%rdi)          # head (Release) — pure TSO movq
	movl	$1, %eax
	retq
```

- Confirmed: **0 `lock` RMW instructions**, **0 `mfence`/`lfence`/`sfence`**, verified 64-byte false-sharing isolation (`head` at offset `0`, `tail` at offset `64`).
- Anomaly identified: see Finding #1 below (redundant slice bounds check against `144(%rdi)`).

### 3.3 `zenon-core`: `hash_partition_bucket`, `ZoneMap::may_match_eq_i64`, `BloomFilter64::may_contain_u64`

- `hash_partition_bucket`: FNV-1a byte loop (`imulq $1099511628211`) + Murmur3 finalizer + `decl %eax; andl %ecx, %eax` power-of-two mask (0 `div`/`idiv`).
- `ZoneMap::may_match_eq_i64` (8 instructions total):
  ```asm
  probe_zone_map_may_match_eq_i64:
  	xorl	%eax, %eax
  	cmpb	$1, 40(%rdi)
  	jne	.LBB10_3
  	cmpq	(%rdi), %rsi
  	jl	.LBB10_3
  	cmpq	8(%rdi), %rsi
  	setle	%al
  .LBB10_3:
  	retq
  ```
- `BloomFilter64::may_contain_u64` (50 instructions total): fully unrolled 3-probe splitmix64 using `btq %rax, %r8; jae .LBB2_4`. LLVM automatically hoisted probe 0 ahead of `h2 = splitmix64(h1)` so a negative first-bit probe exits without computing the second hash.

### 3.4 `zenon-worker/src/simd.rs`: Verified AVX2 Vector Loops *(baseline measured as `zenon-sql`)*

#### `avx2_filter_eq_i64` (4x `i64`/iter, memory-fused `vpcmpeqq` + branchless `MASK4_LUT` compaction)
```asm
.LBB157_14:
	vpcmpeqq	(%rdi,%rsi,8), %ymm0, %ymm1
	movq	%rax, %r11
	vmovmskpd	%ymm1, %eax
	vmovq	(%r10,%rax,8), %xmm1
	vmovd	%esi, %xmm2
	vpbroadcastw	%xmm2, %xmm2
	vpaddw	%xmm1, %xmm2, %xmm1
	vmovq	%xmm1, (%rcx,%r11,2)
	popcntl	%eax, %eax
	addq	%r11, %rax
	addq	$4, %rsi
	cmpq	%r8, %rsi
	jb	.LBB157_14
```

#### `avx2_filter_gt_i64` (4x `i64`/iter, `vpcmpgtq` + `vmovmskpd` + `popcntl`)
```asm
.LBB159_14:
	movq	%rax, %r11
	vmovdqu	(%rdi,%rsi,8), %ymm1
	vpcmpgtq	%ymm0, %ymm1, %ymm1
	vmovmskpd	%ymm1, %eax
	vmovq	(%r10,%rax,8), %xmm1
	vmovd	%esi, %xmm2
	vpbroadcastw	%xmm2, %xmm2
	vpaddw	%xmm1, %xmm2, %xmm1
	vmovq	%xmm1, (%rcx,%r11,2)
	popcntl	%eax, %eax
	addq	%r11, %rax
	addq	$4, %rsi
	cmpq	%r8, %rsi
	jb	.LBB159_14
```

#### `avx2_filter_between_i64` (4x `i64`/iter, dual `vpcmpgtq` + `vpor` + `vmovmskpd`)
```asm
.LBB170_17:
	movq	%rax, %rbx
	vmovdqu	(%rdi,%rsi,8), %ymm2
	vpcmpgtq	%ymm1, %ymm2, %ymm3
	vpcmpgtq	%ymm2, %ymm0, %ymm2
	vpor	%ymm3, %ymm2, %ymm2
	vmovmskpd	%ymm2, %eax
	xorb	$15, %al
	movzbl	%al, %eax
	vmovq	(%r11,%rax,8), %xmm2
	vmovd	%esi, %xmm3
	vpbroadcastw	%xmm3, %xmm3
	vpaddw	%xmm2, %xmm3, %xmm2
	vmovq	%xmm2, (%r8,%rbx,2)
	popcntl	%eax, %eax
	addq	%rbx, %rax
	addq	$4, %rsi
	cmpq	%r9, %rsi
	jb	.LBB170_17
```

#### `avx2_sum_i64` (4x `i64` -> exact `i128`, pure register-only AVX2 `vpblendd`/`vpsrad`/`vpshufd`/`vpaddq`, 0 spills)
```asm
.LBB152_10:
	vmovdqu	(%rdi,%r9,8), %ymm3
	vpblendd	$170, %ymm0, %ymm3, %ymm4
	vpaddq	%ymm1, %ymm4, %ymm1
	vpsrad	$31, %ymm3, %ymm4
	vpshufd	$245, %ymm3, %ymm3
	vpblendd	$170, %ymm4, %ymm3, %ymm3
	vpaddq	%ymm2, %ymm3, %ymm2
	addq	$4, %r9
	cmpq	%r10, %r9
	jb	.LBB152_10
```

#### `avx2_min_max_i64` (4x `i64`/iter, dual `vpcmpgtq` + `vpblendvb`, branchless `cmovlq`/`cmovgq` horizontal reduction)
```asm
.LBB155_12:
	vmovdqu	(%rsi,%rax,8), %ymm2
	vpcmpgtq	%ymm2, %ymm1, %ymm3
	vpblendvb	%ymm3, %ymm2, %ymm1, %ymm1
	vpcmpgtq	%ymm0, %ymm2, %ymm3
	vpblendvb	%ymm3, %ymm2, %ymm0, %ymm0
	addq	$4, %rax
	cmpq	%rcx, %rax
	jb	.LBB155_12
```

#### `avx2_sum_f64` (8x `f64`/iter dual-accumulator `vaddpd`, memory-fused, 39 insns total)
```asm
.LBB151_8:
	vaddpd	(%rdi,%rax,8), %ymm0, %ymm0
	vaddpd	32(%rdi,%rax,8), %ymm1, %ymm1
	addq	$8, %rax
	cmpq	%rdx, %rax
	jb	.LBB151_8
```

### 3.5 `zenon-storage`: `seal_checksum` & `verify_checksum`

```asm
probe_seal_checksum:
	movq	%rdi, %rbx
	movq	_RNvNt..._10zenon_core6crc32c12crc32c_sse42@GOTPCREL(%rip), %r14
	movl	$60, %edx
	xorl	%edi, %edi
	movq	%rbx, %rsi
	callq	*%r14                 # 60B header prefix CRC (indirect GOT call #1)
	leaq	64(%rbx), %rsi
	movl	$16320, %edx
	movl	%eax, %edi
	callq	*%r14                 # 16,320B payload CRC (indirect GOT call #2)
	movl	%eax, 60(%rbx)
```

- Cross-checked directly in `target/release/deps/zenon_storage-*.s` (`ColdPaxPage::encode_page` L48487-48496 and `ColdPaxPage::decode_page`): the identical two indirect GOT calls to `crc32c_sse42` appear in the production library `.s`.
- In `verify_checksum`, the happy path performs **0 heap allocations**; the `1` reported heap alloc (`__rust_alloc(20, 1)`) is exclusively on the cold mismatch error branch (`ZenonError::Corruption("page crc32c mismatch".into())`).

### 3.6 `zenon-wire`: `PrebakedRowDesc::write_to` & `encode_data_row`

- `PrebakedRowDesc::write_to` (35 instructions): single capacity check `cap - len < wire_bytes.len()` -> cold `do_reserve_and_handle`, fast path is a single `memcpy` + `out.len += wire_bytes.len()`. Zero heap allocation when `out` is pre-reserved.
- `encode_data_row` (902 instructions): uses x86-64-v3 `movbeq` for big-endian integer loads and magic-constant `imulq`/`mulq` (`0xCCCCCCCCCCCCCCCD`) for base-10 integer formatting (`0` hardware `div`/`idiv`). Its `2` indirect jumps (`jmpq *%rax` at L9637 and L9665 of `zenon_wire-*.s`) are compiler jump tables (`.LJTI77_1`, `.LJTI77_0`) for the 8-variant `Value` match in Binary and Text modes. However, it exhibits **29 separate `Vec` growth call sites** and **`1x core::fmt::write`** (detailed in Finding #4).

---

## 4. Concrete Optimization Findings & Anomalies

| # | Severity | Crate / Location | Exact Finding in Emitted ASM | Recommended Fix |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Medium (Hot Path)** | `zenon-core/src/mem/spsc.rs` (`SpscRing::try_push`, `SpscRing::try_pop`) | Safe slice indexing `&self.buf[idx & self.mask]` emits a redundant `movq 144(%rdi)` + `cmpq` + `jae panic_bounds_check` on every push and pop because LLVM cannot prove `self.mask < self.buf.len()` across struct fields. | Use `self.buf.get_unchecked(idx & self.mask)` (invariant `self.buf.len() == self.mask + 1` is guaranteed by `with_capacity`), eliminating 1 load, 1 branch, and the panic stub from both hot paths. |
| **2** | **Medium (Hot Path)** | `zenon-wire/src/codec.rs` (`encode_data_row`) | **902 insns**, **16W / 53R stack spills**, **29 `Vec` growth calls** (`22x RawVecInner::reserve::do_reserve_and_handle` + `7x RawVec<u8>::grow_one`) because each match arm checks capacity separately for the 4-byte length prefix and the fixed-width value payload (e.g., `.LBB77_27`/`.LBB77_28` checks `cap - len` twice for `Int64`). Also calls `core::fmt::write` on `(Value::Float64, FormatCode::Text)` (line 994). | (a) Pre-reserve `out.reserve(7 + values.len() * 12)` or batch `[len_be, payload]` writes per fixed-width arm to eliminate double capacity checks and shrink I-cache footprint / spills. (b) Replace `write!(out, "{f}")` with a stack-buffer float formatter (`zmij::Buffer` or `ryu`) to remove `core::fmt::write`. |
| **3** | **Low-Medium** | `zenon-core/src/algo/crc32c.rs` (`crc32c_sse42`) | `crc32c_sse42` lacks `#[inline]`, causing cross-crate callers (`seal_checksum`, `verify_checksum`, `ColdPaxPage::encode_page`/`decode_page`) to emit **2 indirect GOT calls** (`callq *%r14`) per 16 KiB page (including a separate indirect call just for the 60-byte header) during library codegen. Also triggers `#[warn(unreachable_code)]` at `crc32c.rs:47` and retains the 1 KiB `CRC32C_TABLE` in `.rodata` on `x86-64-v3`. | Mark `crc32c_sse42` `#[inline]` (safe on `x86-64-v3` where `sse4.2` is a baseline target feature) so the 60-byte header CRC unrolls inline without call overhead, and `#[cfg]`-gate `crc32c_software` under `#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]`. |
| **4** | **Low** | `zenon-worker/src/simd.rs` (`simd_*` + `avx2_*`) | Both public `simd_*` and private `avx2_*` carry `#[inline(never)]`. This forces 1-instruction `jmp` trampolines on 5 kernels and a **6-instruction non-tail-call wrapper** (`pushq %rbx; movq %rdi, %rbx; callq avx2_min_max_i64; movq %rbx, %rax; popq %rbx; retq`) on `simd_min_max_i64` due to the 24-byte `Option<(i64, i64)>` sret return ABI. | Remove `#[inline(never)]` from private `avx2_*` functions while keeping `#[inline(never)]` on the public `simd_*` entrypoints (on `x86-64-v3`, `avx2` is enabled at compile time so LLVM inlines `avx2_*` directly into `simd_*`). |
| **5** | **Low (Cold Path)** | `zenon-storage/src/page.rs` (`verify_checksum`, `PageHeader::read_from`) | Error paths allocate a 20-byte `String` on the heap via `__rust_alloc` (`ZenonError::Corruption("page crc32c mismatch".into())`). Happy path is strictly `0` heap allocations. | Consider `Cow<'static, str>` for `ZenonError::Corruption` if error-path zero-alloc is desired. |

---

## Post-Audit Micro-Architectural Fixes Applied & Re-Verified (`-C target-cpu=x86-64-v3`)

All 4 coordinator-side ASM findings from the initial audit were applied and re-verified with zero compiler warnings:

1. **`zenon-core/src/mem/spsc.rs` (`SpscRing::try_push`, `try_pop`)**: Replaced slice indexing with bounds-invariant `self.buf.get_unchecked(idx & self.mask)` (power-of-two capacity guarantees `idx & mask < buf.len()`), removing the redundant load + `panic_bounds_check` stub on every push/pop.
2. **`zenon-core/src/algo/crc32c.rs` (`crc32c_sse42`)**: Added `#[inline]` and gated software fallback under `#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]`. Re-auditing `seal_checksum` + `verify_checksum` confirmed **0 indirect GOT calls** (`Indirect Jumps: 0`, `84` combined instructions, inline `crc32q`).
3. **`zenon-worker/src/simd.rs` (`avx2_*`)**: Replaced `#[inline(never)]` on private `avx2_*` helpers with `#[inline]` while keeping `#[inline(never)]` on public `simd_*` entrypoints, eliminating all 6 `jmp`/sret trampolines (`0` allocs, `0` `div`, `0` spills, `0` indirect jumps, `0` `lock`).
4. **`zenon-wire/src/codec.rs` (`encode_data_row`)**: Added upfront single-pass `out.reserve(est)` and contiguous stack-batched `[len_be, payload]` writes, cutting emitted size from **902 → 779 insns** and cold growth stubs from **30 → 20** (0 heap allocations on pre-sized connection buffers).

---

## Multi-Raft Topology & Peer Wire Framing (`zenon-topology`) — x86-64-v3 Hot-Path ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-topology --lib --release -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_topology-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row below was measured by matching the exact single mangled function symbol in `audit_asm.py --json` (`decode_peer_frame` and its callee `try_decode_peer_frame` are reported separately so no counts are conflated).

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Inline `crc32q` / `crc32b` | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :---: | :--- |
| `zenon-topology` | `TopologySnapshot::route_key` | 145 | 0 | 0 | 0 | 0 | 2 / 4 | 0 / 1 | 0 / 0 | 0 | 0 | **PASS** (SIMD SwissTable + `partition_point`, 0 allocs, 0 `lock`) |
| `zenon-topology` | `MultiRaftCore::is_lease_valid` | 61 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 | 0 / 0 | 0 | 0 | **PASS** (leaf fn, 0 spills, 0 clock syscalls, 0 `lock`) |
| `zenon-topology` | `encode_peer_frame` | 237 | 10 | 0 | 0 | 0 | 1 / 8 | 0 / 4 | 0 / 0 | 0 | 2 `crc32q` + 5 `crc32b` | **PASS** (inline `crc32q`) / **OPT** (8 `Vec` growth stubs + slice bounds check) |
| `zenon-topology` | `decode_peer_frame` | 72 | 1 | 0 | 0 | 0 | 4 / 4 | 4 / 10 | 0 / 0 | 0 | 0 *(calls `try_decode`)* | **PASS** (0 happy-path allocs) / **OPT** (double stack copy of 48B return) |
| `zenon-topology` | `try_decode_peer_frame` | 175 | 5 | 0 | 0 | 0 | 0 / 0 | 0 / 16 | 0 / 0 | 0 | 2 `crc32q` + 5 `crc32b` | **PASS** (inline `crc32q`, 0 spills, 0 happy-path allocs; 5 cold err allocs) |

*Note:* `audit_asm.py` measured `0` explicit `syscall` instructions and `0` cold dealloc/drop calls across all 5 functions above.

### Key Verified x86-64-v3 Instruction Excerpts

#### `MultiRaftCore::is_lease_valid` (61 insns, leaf function, 0 spills, 0 clock syscalls, 0 `lock`)
```asm
	movq	104(%rdi), %rdx
	xorq	%rsi, %rdx
	movq	_RNvNtNt..._8foldhash4seed6global19GLOBAL_SEED_STORAGE@GOTPCREL(%rip), %rax
	mulxq	(%rax), %rax, %r8          # BMI2 64x64->128 foldhash
	xorq	%rax, %r8
	...
.LBB136_4:
	vmovdqu	(%rdx,%rdi), %xmm2         # 16-byte SwissTable control group
	vpcmpeqb	%xmm0, %xmm2, %xmm3
	vpmovmskb	%xmm3, %r9d
	...
	tzcntl	%r9d, %r10d                # BMI1 trailing-zero match slot
	...
.LBB136_11:
	movb	$1, %al
	cmpb	$1, -9(%rdx)               # mode == Quorum
	jne	.LBB136_2
	cmpq	$2, -328(%rdx)             # voters.len() > 1
	jb	.LBB136_2
	cmpb	$1, -10(%rdx)              # committed_in_current_term
	jne	.LBB136_1
	cmpq	-48(%rdx), %rcx            # now_ns <= lease_deadline_ns (deterministic param)
	setbe	%al
	retq
```

#### `encode_peer_frame` & `try_decode_peer_frame` — 100% Inlined Hardware SSE4.2 `crc32q` / `crc32b`
```asm
# encode_peer_frame (L51990-L52022): 12B header unrolled + 8B/iter payload loop (0 GOT calls)
	movl	$4294967295, %r13d
	crc32q	(%rax), %r13               # header bytes [0..8]
	crc32b	8(%rax), %r13d             # header bytes [8..12] unrolled
	crc32b	9(%rax), %r13d
	crc32b	10(%rax), %r13d
	crc32b	11(%rax), %r13d
	...
.LBB198_18:
	crc32q	(%rcx,%rdi), %r13          # payload 8B/iter
	addq	$8, %rdi
	cmpq	%rdi, %rdx
	jne	.LBB198_18

# try_decode_peer_frame (L52466-L52503): register-direct bytes [8..12] + 8B/iter payload loop
	movl	$4294967295, %edx
	crc32q	(%rsi), %rdx               # header bytes [0..8]
	crc32b	%r10b, %edx                # header bytes [8..12] directly from registers
	crc32b	%r9b, %edx
	crc32b	%r8b, %edx
	crc32b	%r11b, %edx
	...
.LBB200_17:
	crc32q	(%r8,%r11), %rdx           # payload 8B/iter
	addq	$8, %r11
	cmpq	%r11, %r10
	jne	.LBB200_17
	...
	xorl	%r11d, %edx                # !(calc) ^ stored == 0xFFFF_FFFF (elides notl)
	cmpl	$-1, %edx
	je	.LBB200_22
```

### Multi-Raft Topology Concrete Optimization Findings & Anomalies

| # | Severity | Location | Exact Finding in Emitted ASM | Recommended Fix |
| :-: | :--- | :--- | :--- | :--- |
| **TOP-1** | **Medium (Hot Path)** | `zenon-topology/src/transport/wire.rs:67-76` (`encode_peer_frame`) | Despite `out.reserve(PEER_FRAME_HEADER_SIZE + payload.len())` on line 68, the 7 subsequent per-field `out.extend_from_slice` / `out.push` calls prevent LLVM from proving spare capacity across `do_reserve_and_handle`, emitting **8 separate `Vec` growth stubs** (`6x RawVecInner::reserve::do_reserve_and_handle` + `2x RawVec<u8>::grow_one`) plus a redundant bounds check (`cmpq $7, %r13; jbe slice_index_fail`) on `&out[0..12]`. Remaining `2` of `10` heap allocs are cold `ZenonError::InvalidArg` string allocs. | Assemble the 16-byte header on the stack (`let mut hdr = [0u8; 16]`), compute `crc32c_append(crc32c(&hdr[0..12]), payload)` (zero bounds check), write `hdr[12..16]`, then call `out.reserve(16 + payload.len())` followed by `out.extend_from_slice(&hdr)` + `out.extend_from_slice(payload)` (eliminates 6 growth stubs and `slice_index_fail`). |
| **TOP-2** | **Low** | `zenon-topology/src/transport/wire.rs:80-87` (`decode_peer_frame` -> `try_decode_peer_frame`) | `try_decode_peer_frame` is not `#[inline]`, so `decode_peer_frame` calls `try_decode_peer_frame@GOTPCREL(%rip)` with a 104-byte stack frame (`subq $104, %rsp`) and copies the 48-byte `Result<Option<...>>` twice across stack slots (`4W / 4R` spills, `4A / 10U` vector moves). | Add `#[inline]` to `try_decode_peer_frame` so `decode_peer_frame` eliminates the GOT call, 104-byte frame, and double stack copy. |
| **TOP-3** | **Low (Cold Path)** | `zenon-topology/src/transport/wire.rs` (`encode_peer_frame`, `decode_peer_frame`, `try_decode_peer_frame`) | All error branches (`2` in `encode_peer_frame`, `1` in `decode_peer_frame`, `5` in `try_decode_peer_frame`) call `__rust_alloc` to heap-allocate static error strings (`ZenonError::InvalidArg` / `WireProtocol` / `Corruption(String)`). Happy path is strictly `0` heap allocations (when `out` is pre-sized for `encode_peer_frame`). | Same as Core Finding #5: `Cow<'static, str>` on `ZenonError` variants would eliminate cold error allocations if desired. |

### Multi-Raft Topology Post-Audit Micro-Architectural Fixes Applied
1. **`encode_peer_frame` (`zenon-topology/src/transport/wire.rs`)**: Assembled the 16-byte frame header on the stack (`[u8; 16]`) and computed `crc32c(&hdr[0..12])` before issuing two contiguous `extend_from_slice` calls after `out.reserve(16 + payload.len())`, eliminating 6 per-field `Vec` growth stubs and the `&out[0..12]` bounds check.
2. **`try_decode_peer_frame` (`zenon-topology/src/transport/wire.rs`)**: Added `#[inline]` to eliminate the `GOTPCREL` indirect call and 48B return-value double copy inside `decode_peer_frame`.

---

## Per-Core & Multiplexed Connection Pooling (`zenon-pool`) — x86-64-v3 Hot-Path ASM Audit

### Methodology & Reproduction
Both `CorePool<K, R>::try_acquire` (`#[inline(never)]`) and `MultiplexedPool<K, R>::try_acquire_stream` (`#[inline(never)]`) are generic over `<K, R>`, so library-only `--lib` emission does not monomorphize them. To audit their exact emitted machine code without modifying any Zenon source file, `crates/zenon-pool/src/lib.rs` and a thin monomorphization probe (`CorePool<ZenonPoolKey, ProbeConn>` and `MultiplexedPool<ZenonPoolKey, ProbeConn>`) were compiled with `rustc 1.98.0 (88d9e12ae 2026-08-18)`, `--edition 2024`, `-C opt-level=3`, `-C codegen-units=1`, `-C panic=abort`, `-C target-cpu=x86-64-v3`, linked against the workspace's `libzenon_core` and `libzenon_topology` rlibs (`cargo rustc -p zenon-pool` was temporarily blocked at audit time by an in-progress `crates/zenon-worker/Cargo.toml` member entry in root `Cargo.toml`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 monomorphized function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | Cold Deallocs / Drops | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics (`audit_asm.py`) | Hardware Bit-Scan Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-pool` | `CorePool::<ZenonPoolKey, ProbeConn>::try_acquire` | 179 | 0 | 0 | 0 | 0 | 0 | 2 / 3 | 0 / 2 | 0 / 1 *(cold `yield_now`)* | 5 *(2 on uncontended hit)* | `tzcntq`, `btrq` | **PASS** (`tzcntq` on `ready_mask`, 0 allocs, 0 `div`) / **OPT** (bounds checks, 7-branch key eq, metrics `lock`) |
| `zenon-pool` | `MultiplexedPool::<ZenonPoolKey, ProbeConn>::try_acquire_stream` | 184 | 0 | 1 *(`Arc::drop_slow`)* | 0 | 0 | 0 | 1 / 0 | 0 / 0 | 0 / 1 *(cold `yield_now`)* | 8 *(+5 slow-path `lock andq`/`orq`; 5 executed on hit)* | `andnq`, 2x `tzcntq`, `blsrq`, `shlxq`, `btrq` | **PASS** (`tzcntq` + lock-free CAS on `MuxBitmap`, 0 allocs) / **WARN** (redundant `Arc` refcount churn: 2x `lock incq` + `lock decq`) |

*Note on `lock` counts:* `audit_asm.py` matches `lock {cmpxchg,dec,inc,xadd,xchg,add,sub}*` (`8` instructions in `try_acquire_stream`). Raw `.s` inspection also identifies `5` cold/boundary-path `lock andq`/`lock orq` updates to `conn_avail_mask`/`conn_goaway_mask` (0 executed on a non-exhausting healthy stream hit). Both functions have `0` explicit `syscall` instructions.

### Key Verified x86-64-v3 Instruction Excerpts

#### `CorePool::<ZenonPoolKey, ProbeConn>::try_acquire` — BMI1 `tzcntq` + `btrq` on `ready_mask`
```asm
.LBB0_26:
	xorl	%eax, %eax
	tzcntq	%rcx, %rax             # BMI1 trailing_zeros() on KeyBucket::ready_mask
	btrq	%rax, %rcx             # clear selected slot bit
	movq	%rcx, (%rsi,%r9)       # store updated ready_mask
	shll	$5, %eax               # slot_idx * 32B
```

#### `MultiplexedPool::<ZenonPoolKey, ProbeConn>::try_acquire_stream` — Lock-Free `MuxBitmap` Scan & CAS Bit Clear
```asm
	movq	(%rsi), %rax           # MuxBitmap::conn_avail_mask (Acquire, offset +0)
	movq	16(%rsi), %rdx         # MuxBitmap::conn_goaway_mask (Acquire, offset +16)
	andnq	%rax, %rdx, %rdi       # BMI1 ANDN: avail = conn_avail_mask & !conn_goaway_mask
	...
.LBB1_24:
	xorl	%r10d, %r10d
	tzcntq	%rdi, %r10             # BMI1 trailing_zeros() -> conn idx c
	blsrq	%rdi, %rdi             # BMI1 avail &= avail - 1
	shlxq	%r10, %r8, %r9         # BMI2 c_bit = 1u64 << c
	movq	64(%rsi,%r10,8), %rax  # stream_free_masks[c] (Acquire, cache line 1 = offset +64)
	.p2align	4
.LBB1_25:
	testq	%rax, %rax
	je	.LBB1_26
	xorl	%r14d, %r14d
	tzcntq	%rax, %r14             # BMI1 trailing_zeros() -> stream idx s
	movq	%rax, %r15
	btrq	%r14, %r15             # next = free & !(1u64 << s)
	lock		cmpxchgq	%r15, 64(%rsi,%r10,8)  # lock-free atomic bit clear
	jne	.LBB1_25
```

### Connection Pool Concrete Optimization Findings & Anomalies

| # | Severity | Location | Exact Finding in Emitted ASM | Recommended Fix |
| :-: | :--- | :--- | :--- | :--- |
| **POOL-1** | **High (Hot Path)** | `zenon-pool/src/mux.rs:178,216,532-538` (`MultiplexedPool::try_acquire_stream` -> `MuxGroup::try_acquire_stream`) | Every stream acquisition hit executes **3 `lock` RMW refcount ops** on the shared `Arc<MuxGroup<R>>`: `lock incq (%rcx)` (L333, `Arc::clone` in `MultiplexedPool::try_acquire_stream`), a second `lock incq (%rcx)` (L442, `Arc::clone(self)` inside `MuxGroup::try_acquire_stream`), and an immediate `lock decq (%rcx)` (L450, dropping the temporary `Arc` on return, plus cold `Arc::drop_slow` stub). | Change `MuxGroup::try_acquire_stream(self: &Arc<Self>)` to take `self: Arc<Self>` by value and move `self` directly into `MuxSlotGuard { group: self, ... }`. Eliminates both the redundant `lock incq` and `lock decq` on every hit (dropping uncontended hit `lock` ops from **5 → 3**). |
| **POOL-2** | **Medium (Hot Path)** | `zenon-pool/src/lane.rs:474-490` (`CorePool::try_acquire`) | `hits`/`misses`/`evictions` are updated via `lock incq` / `lock addq` *after* releasing `core_lane.lock_state`, so an uncontended hit performs **2 `lock` RMWs** (`lock cmpxchgb` + `lock incq`) even though `CoreLane` already held exclusive ownership under `lock_state`. | Update `hits`/`misses`/`evictions` inside the already-held `CoreLane` guard with single-writer `load(Relaxed) + add + store(Relaxed)` (compiles to plain `incq`/`addq` without `lock` prefix), reducing uncontended hit `lock` ops from **2 → 1**. |
| **POOL-3** | **Low-Medium** | `zenon-pool/src/lane.rs:448,234`, `zenon-pool/src/mux.rs:528` (`lane()`, `shard()`, `buckets[idx]`) | Safe slice indexing emits `2x panic_bounds_check` in both `try_acquire` (`lanes[lane & mask]`, `buckets[bucket_idx]`) and `try_acquire_stream` (`shards[lane & mask]`, `groups[idx]`) despite power-of-two `mask == len - 1` and lockstep slab lengths. | Use `get_unchecked` with documented invariants (matching the `SpscRing` fix). |
| **POOL-4** | **Low-Medium** | `zenon-pool/src/key.rs:45` (`ZenonPoolKey` `PartialEq`) | Derived 7-field `PartialEq` compiles to **7 sequential compares + 7 branches per key** (`cmpl`/`cmpw`/`cmpb`/`cmpb`/`cmpl`/`cmpl`/`cmpq`) in both `CorePool::try_acquire` (L91-L104) and `MultiplexedPool::try_acquire_stream` (L314-L327). | Implement `PartialEq` over the 24-byte `#[repr(C)]` layout as three `u64` comparisons (or branchless XOR+OR across 3 `u64` words) to collapse 7 branches into 1 per probed bucket. |
| **POOL-5** | **Low (Contended Path)** | `zenon-pool/src/lane.rs:390`, `zenon-pool/src/mux.rs` (`CoreLane::lock`, `MuxShard::lock`) | Spin retry loop executes `pause; lock cmpxchgb` directly without a read-only `load(Relaxed) == 0` check (TAS instead of TTAS), causing unnecessary RFO traffic under contention. | Add `while self.lock_state.load(Ordering::Relaxed) != 0 { hint::spin_loop(); }` inside the retry loop before attempting `compare_exchange_weak`. |

### `zenon-pool` Post-Audit Micro-Architectural Fixes Applied
1. **`MuxGroup::try_acquire_stream(self: Arc<Self>)` (`zenon-pool/src/mux.rs`)**: Takes `Arc<Self>` by value and moves it straight into `MuxSlotGuard`, removing 2 redundant `lock incq`/`lock decq` refcount RMWs on every stream hit (uncontended hit `lock` ops: `5 → 3`).
2. **`CorePool::try_acquire` (`zenon-pool/src/lane.rs`)**: Updates `LaneMetrics` (`hits`/`misses`/`evictions`) via plain `load(Relaxed) + add + store(Relaxed)` while holding exclusive `core_lane.lock()`, reducing uncontended hit `lock` ops from `2 → 1`, and uses power-of-two `get_unchecked(lane & mask)`.
3. **`ZenonPoolKey::eq` (`zenon-pool/src/key.rs`)**: Replaced derived 7-branch field compare with branchless 3× `u64` word XOR+OR comparison (`(a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2) == 0`).

---

### Worker Chunk Framing & AVX2 Kernels (`zenon-worker`) — x86-64-v3 Hot-Path ASM Audit

#### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-worker --lib --release -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_worker-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

#### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-worker` | `chunk::encode_chunk_frame` | 77 | 0 *(1 cold `format_inner`)* | 0 | 0 | 0 | 11 / 2 *(10W cold `format!`)* | 0 / 0 | 0 / 0 | 0 | 3x `crc32q` + 1x `crc32b` (inline) | **PASS** (inline `crc32q`, 0 happy-path allocs, 0 `div`, 0 `lock`) |
| `zenon-worker` | `simd::simd_filter_gt_i64` | 58 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 | 0 / 0 | 0 | `vmovdqu`, `vpcmpgtq`, `vmovmskpd`, `popcntl` | **PASS** (zero regression, 0 trampolines, 0 spills) |
| `zenon-worker` | `simd::simd_sum_i64` | 99 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 | 0 / 0 | 0 | `vmovdqu`, `vpblendd`, `vpsrad`, `vpshufd`, `vpaddq` | **PASS** (zero regression, 0 trampolines, 0 spills) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 3 symbols. No separate `avx2_filter_gt_i64` or `avx2_sum_i64` symbols exist — both AVX2 kernels are directly inlined into their public `simd_*` entrypoints (zero trampoline overhead).

#### Key Verified Excerpt (`encode_chunk_frame` — Unrolled 16B Header `crc32q` + 8B/iter Payload Loop)
```asm
.LBB189_5:
	movq	80(%rsp), %rdi
	movl	$1514358859, (%rdi)        # CHUNK_MAGIC
	movl	%esi, 4(%rdi)              # req_id
	movl	%edx, 8(%rdi)              # chunk_seq
	movw	%cx, 12(%rdi)              # flags
	movw	%r9w, 14(%rdi)             # payload_len
	movl	$4294967295, %eax
	crc32q	(%rdi), %rax               # header [0..8] inline
	crc32q	8(%rdi), %rax              # header [8..16] inline
	...
.LBB189_7:
	crc32q	(%r8,%rsi), %rax           # payload 8B/iter
	addq	$8, %rsi
	cmpq	%rsi, %rcx
	jne	.LBB189_7
```

#### Minor Cold-Path Observation (`encode_chunk_frame`)
- **Low (`zenon-worker/src/chunk.rs:51-65`)**: The two cold `format!(...)` error arms (`alloc::fmt::format::format_inner`) reserve a 56-byte stack frame (`subq $56, %rsp`) and emit 1 unconditional store on the happy path (`movq %r14, 48(%rsp)`) alongside 10 cold `format!` argument stores (`11W / 2R` total; the `2R` are incoming stack-argument reads for `out_slot`). Outlining error formatting into `#[cold] #[inline(never)]` helpers would remove the 56-byte stack frame and happy-path store if desired.

---

## Transport Framing & XDP Bucket Steering (`zenon-transport`) — x86-64-v3 Hot-Path ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-transport --lib --release -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_transport-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-transport` | `proto::encode_l4_req` | 97 | 0 *(1 cold `format_inner`)* | 0 | 0 | 0 | 11 / 3 *(10W cold `format!`)* | 0 / 0 | 0 / 0 | 0 | 3x `crc32q` + 5x `crc32b` (inline, reg-only hdr) | **PASS** (inline `crc32q`, 0 happy-path allocs, 0 `div`, 0 `lock`) |
| `zenon-transport` | `XdpBucketSteerer::classify_packet` | 31 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `btq` drop mask + direct 256-entry LUT `movzwl` | **PASS** (pure 31-insn leaf fn, 0 spills, 0 allocs, 0 `div`, 0 `lock`) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions for both symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `XdpBucketSteerer::classify_packet` (31 insns, leaf function, 0 spills, 0 allocs, 0 `div`, 0 `lock`)
```asm
	movl	(%rsi), %ecx               # magic
	movw	$1, %ax                    # default DropInvalidMagic
	cmpl	$1514358859, %ecx          # CHUNK_MAGIC
	je	.LBB3_9
	cmpl	$1514943570, %ecx          # L4_REQ_MAGIC
	jne	.LBB3_4
	...
	movzbl	8(%rsi), %eax              # bucket_id & 0xFF
	movzwl	10(%rsi), %ecx             # tenant_id
	cmpw	$63, %cx
	ja	.LBB3_11
	movq	512(%rdi), %rdx            # tenant_drop_mask
	btq	%rcx, %rdx                 # hardware bit-test drop mask
	jae	.LBB3_11
	movw	$2, %ax                    # DropQuotaExceeded
	retq
.LBB3_11:
	movzbl	%al, %eax
	movzwl	(%rdi,%rax,2), %edx        # direct 256-entry bucket_to_core LUT
	xorl	%eax, %eax                 # ForwardToCore
	retq
```

#### `proto::encode_l4_req` (97 insns, register-SROA'd header + inline `crc32q`)
```asm
.LBB26_2:
	...
	movl	$4294967295, %r11d
	crc32q	%rsi, %r11                 # header [0..8] directly from reg (zero stack spill)
	...
	crc32q	%rax, %r11                 # header [8..16] directly from reg
	crc32b	%dl, %r11d                 # header [16..20] payload_len bytes
	crc32b	%r10b, %r11d
	xorl	%ecx, %ecx
	crc32b	%cl, %r11d
	crc32b	%cl, %r11d
	...
.LBB26_4:
	crc32q	(%r9,%rdi), %r11           # payload 8B/iter
	addq	$8, %rdi
	cmpq	%rdi, %rcx
	jne	.LBB26_4
```

### Minor Cold-Path Observation (`encode_l4_req`)
- **Low (`zenon-transport/src/proto.rs:63-77`)**: No hot-path anomalies. Like `encode_chunk_frame`, the two cold `format!(...)` error arms (`alloc::fmt::format::format_inner`) reserve a 48-byte stack frame (`subq $48, %rsp`) and emit 1 unconditional store on the happy path (`movq %r14, 40(%rsp)`) alongside 10 cold `format!` argument stores (`11W / 3R` total; the `3R` are incoming stack-argument reads at `80/88/96(%rsp)`). Outlining error formatting into `#[cold] #[inline(never)]` helpers would eliminate the stack frame and happy-path store if desired.

---

## RBAC Bitmask Enforcement (`zenon-identity`) — x86-64-v3 Hot-Path ASM Audit

### Reproduction Command & Methodology
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-identity --release --lib -- --emit asm
```
Audited artifacts: `target/release/deps/zenon_identity-*.s` (`check_base_perm_asm`, `check_perm_asm`) and an out-of-tree isolated `#[inline(never)]` probe compiled with identical flags (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `codegen-units = 1`, `panic = "abort"`) for `#[inline] IdentitySnapshot::effective_mask`.

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-identity` | `store::check_base_perm_asm` | 6 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Branchless BMI1 `andnq` + `xorq`/`orq`/`sete` | **PASS** (6 insns `< 15`, 0 branches, 0 alloc, 0 lock, 0 bounds) |
| `zenon-identity` | `store::check_perm_asm` | 124 | 2 *(cold `Err` only)* | 0 | 0 | 0 | 0 / 0 | 0 / 4 *(cold `Err` copy)* | 0 / 0 | 0 | 2x BMI1 `andnq`, `testw %r10w,%r10w; jns` (bit-15), `cmovneq` bsearch | **PASS** (Tier-1 `andnq; je` skips bsearch, 0 `Ok` allocs, 0 spills, 0 `lock`) |
| `zenon-identity` | `IdentitySnapshot::effective_mask` *(probe)* | 146 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 1 *(SwissTable)* | 0 / 0 | 0 | `andl $32767`, `testw %r9w,%r9w; cmovsl; js` (bit-15), `shll $5`, `mulxq` | **PASS** (bit-15 Global vs Tenant dispatch + O(1) dense indexing, 0 allocs, 0 spills, 0 `lock`) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 3 symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `check_base_perm_asm` (6 instructions total, 100% branchless, BMI1 `andnq`, 0 spills, 0 allocs, 0 locks)
```asm
_RNvNtCs23m2oNsKI0v_14zenon_identity5store19check_base_perm_asm:
	xorq	16(%rdi), %rsi         # cache.cached_epoch ^ snap_epoch
	movq	24(%rdi), %rax         # cache.base_mask
	andnq	%rdx, %rax, %rax       # BMI1 ANDN: required & !base_mask
	orq	%rsi, %rax             # (epoch_diff) | (missing_bits)
	sete	%al                    # true iff both zero
	retq
```

#### `check_perm_asm` — Tier-1 Fast Path Short-Circuit (skips `table_perms` binary search)
```asm
	movq	16(%rsi), %rax         # cache.cached_epoch
	cmpq	336(%rdx), %rax        # == snap.epoch
	jne	.LBB164_15             # cold Err("identity epoch mismatch")
	movq	24(%rsi), %rax         # cache.base_mask
	andnq	%rcx, %rax, %rdi       # BMI1 ANDN: required & !base_mask
	je	.LBB164_17             # Tier-1 hit -> Ok(()) immediately, skipping binary search!
```

#### `IdentitySnapshot::effective_mask` — Bit-15 Global vs Tenant Dispatch + O(1) Dense Slot Index
```asm
	movl	%esi, %r9d
	andl	$32767, %esi           # slot_index = role_id & 0x7FFF
	xorl	%r10d, %r10d           # lookup_tenant = 0 (Global)
	testw	%r9w, %r9w             # bit-15 sign-flag test (3B compact form of testw $0x8000)
	cmovsl	%edx, %r10d            # bit-15 == 1 -> lookup_tenant = tenant_id
	js	.LBB0_14               # bit-15 == 1 -> Tenant path (mulxq foldhash + SIMD SwissTable)
	cmpq	%rsi, 16(%rdi)         # bit-15 == 0 -> Global dense O(1) slice check
	jbe	.LBB0_23
	leaq	8(%rdi), %r12
	movq	(%r12), %r10           # global_roles.as_ptr()
	shll	$5, %esi               # idx * 32B (O(1) dense slot address)
	testb	$1, (%r10,%rsi)        # Option::Some discriminant
	je	.LBB0_23
```

### Minor Optimization Observations (`zenon-identity/src/store/{session,users}.rs`)
1. **Low (`check_perm_asm`) — Unconditional 6-register callee-saved prologue on Tier-1 fast path**: Because the Tier-2 `table_perms` binary search and two cold `Err(ZenonError::AuthFailed(String))` allocs (`17B` + `23B`) live inline in `check_perm_asm`, even a Tier-1 `base_mask` hit executes `pushq`/`popq` of 6 callee-saved registers (`rbp, r15..r12, rbx`). Outlining the Tier-2 lookup / cold error builders as `#[cold] #[inline(never)]` would make the Tier-1 fast path a shrink-wrapped leaf path.
2. **Low (`IdentitySnapshot::table_mask`, L180)** — Redundant bounds check after `binary_search_by_key`: `self.table_perms[idx].table_mask` emits 1 cold `cmpq; jae panic_bounds_check` in both `check_perm_asm` (`.LBB164_26`) and `effective_mask` (`.LBB0_31`); `self.table_perms.get(idx)?.table_mask` avoids the panic stub.

---

## TLS Epoch Revocation (`zenon-tls`) — x86-64-v3 Hot-Path ASM Audit

### Reproduction Command & Methodology
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-tls --release --lib -- --emit asm
```
Audited artifacts: `target/release/deps/zenon_tls-*.s` (`check_tls_epoch_asm`, `TlsEngine::check_tls_session`) and an out-of-tree isolated `#[inline(never)]` probe compiled with identical flags (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `codegen-units = 1`, `panic = "abort"`) for `#[inline] TlsEngine::is_serial_revoked`.

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | Cold Deallocs / Drops | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-tls` | `engine::check_tls_epoch_asm` | 6 | 0 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `cmpq`, `movzbl`, `sete`, `xorb`, `orb` | **PASS** (6 insns `< 10`, 100% branchless, 0 alloc, 0 spill, 0 lock, 0 bounds) |
| `zenon-tls` | `TlsEngine::check_tls_session` | 128 | 1 *(cold `Err` only)* | 1 *(`Arc::drop_slow`)* | 0 | 0 | 0 | 8 / 8 *(slow path)* | 0 / 3 | 0 / 0 | 2 *(0 on fast path; slow `ArcSwap` drop)* | Pure TSO `movq` Acquire + `cmpq; je` fast path; AVX `vpxor`/`vpor`/`vptest` on slow path | **PASS** (epoch match skips `ArcSwap` & bsearch completely, 0 happy-path allocs, 0 fast-path locks) |
| `zenon-tls` | `TlsEngine::is_serial_revoked` *(probe)* | 143 | 0 | 1 *(`Arc::drop_slow`)* | 0 | 0 | 0 | 8 / 5 | 0 / 2 | 0 / 0 | 2 *(`ArcSwap` hybrid guard drop)* | Contiguous 21B stride `CertSerial` `cmovneq` bsearch + AVX `vmovdqu`/`vpxor`/`vpor`/`vptest` | **PASS** (contiguous sorted `CertSerial` bsearch, 0 allocs, 0 mutex/spinlocks) |

*Note:* `audit_asm.py` reported `0` explicit `syscall` instructions across all 3 symbols. In `check_tls_session` and `is_serial_revoked`, the `2` `lock` instructions (`lock cmpxchgq %rcx, (%rdx)` + fallback `lock decq`) belong strictly to `arc_swap`'s lock-free `HybridProtection` guard release when reading `ArcSwap<Vec<CertSerial>>` (bypassed entirely on `check_tls_session`'s epoch-match fast path).

### Key Verified x86-64-v3 Instruction Excerpts

#### `check_tls_epoch_asm` (6 instructions total, 100% branchless, 0 spills, 0 allocs, 0 locks)
```asm
_RNvNtCshuUq38Ww25p_9zenon_tls6engine19check_tls_epoch_asm:
	cmpq	%rsi, (%rdi)           # meta.cached_tls_epoch == current_epoch
	movzbl	29(%rdi), %eax         # meta.has_peer_cert
	sete	%cl                    # epoch_match
	xorb	$1, %al                # !has_peer_cert
	orb	%cl, %al               # !has_peer_cert || epoch_match
	retq
```

#### `TlsEngine::check_tls_session` — Fast-Path Epoch Match Short-Circuit (0 `lock`s, 0 allocs, skips `ArcSwap` & binary search)
```asm
	cmpb	$0, 29(%rdx)           # !meta.has_peer_cert
	je	.LBB82_1               # -> Ok(()) immediately
	movq	136(%rsi), %r12        # self.epoch.load(Ordering::Acquire) -> pure TSO movq
	cmpq	%r12, (%rdx)           # == meta.cached_tls_epoch
	je	.LBB82_1               # -> Ok(()) immediately (skips ArcSwap + binary search)
```

#### `TlsEngine::is_serial_revoked` — Contiguous 21-Byte Sorted `CertSerial` Binary Search + AVX Final Match
```asm
.LBB3_24:                              # binary search over contiguous &[CertSerial] (stride 21B)
	movq	%rbx, %r14
	shrq	%r14
	leaq	(%r14,%r15), %r12
	leaq	(%r12,%r12,4), %rax
	leaq	(%r12,%rax,4), %rdi    # idx * 21
	cmpb	%bpl, (%r13,%rdi)      # compare serial.len
	seta	%al
	jne	.LBB3_26
	...
.LBB3_19:                              # final 20-byte AVX equality check
	vmovdqu	1(%r13), %xmm0
	vmovd	17(%r13), %xmm1
	movq	56(%rsp), %rax
	vmovd	17(%rax), %xmm2
	vpxor	%xmm2, %xmm1, %xmm1
	vpxor	1(%rax), %xmm0, %xmm0
	vpor	%xmm0, %xmm1, %xmm0
	vptest	%xmm0, %xmm0
	sete	%bl
```

### Minor Low-Severity Observation (`zenon-tls/src/engine.rs:399-412`)
- **Low (`TlsEngine::check_tls_session`) — Unconditional 6-register prologue on fast path**: Because the slow revocation check (`ArcSwap::load` + `CertSerial` binary search + cold 19B `"certificate revoked"` error alloc) is inlined into `check_tls_session`, the epoch-match fast path executes `pushq`/`popq` of 6 callee-saved regs + `subq $72, %rsp`. Outlining lines 407–410 into a `#[cold] #[inline(never)]` helper would let the fast path shrink-wrap to a zero-frame leaf path.

---

## Ring WAL NT-Copy & Slot Masks (`zenon-wal`) — x86-64-v3 Hot-Path ASM Audit

### Reproduction Commands & Methodology
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-core --release --lib -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-wal --release --lib -- --emit asm
```
Audited artifacts: non-temporal sector/byte streaming kernels (now owned directly in `zenon-wal/src/ring/sector.rs` and `zenon-backup/src/format.rs`), `target/release/deps/zenon_wal-*.s` (`InOrderCommitBarrier::complete_out_of_order`), and an out-of-tree isolated `#[inline(never)]` probe compiled with identical flags (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `codegen-units = 1`, `panic = "abort"`) for `#[inline(always)] RingSlotPool::acquire_next_slot`.

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-wal` | `ring::sector::stream_sector_nt` | 18 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `cmpq $4096`, `testb $31`, tail-`jmp` | **PASS** (0 alloc, 0 spill, 0 `lock`) |
| `zenon-wal` | `ring::sector::stream_sector_nt_avx2` | 21 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 4 | 0 / 0 | 0 | 4x `vmovups` + **4x `vmovntdq`** (128B/iter) | **PASS** (0 alloc, 0 spill, 0 bounds, 0 `dst` reads, 0 `lock`) |
| `zenon-backup` | `stream_bytes_nt_aligned` *(initial audit)* | 24 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `andq $-4096`, `testb $31`, tail-`jmp` | **PASS** (0 alloc, 0 spill, 0 `lock`) |
| `zenon-backup` | `stream_bytes_nt_avx2` *(initial audit)* | 81 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 12 | 0 / 0 | 0 | 12x `vmovups` + **12x `vmovntdq`** (main + staged tail + zero pad) | **PASS** (`vmovntdq` streaming + zero tail cache pollution, 0 alloc, 0 `lock`) |
| `zenon-wal` | `RingSlotPool::acquire_next_slot` *(probe)* | 26 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | BMI1 **`tzcntq`** + **`btrq`** + `shll $5` | **PASS** (26-insn leaf fn, O(1) 1-bit claim, 0 alloc, 0 spill, 0 bounds, 0 `lock`) |
| `zenon-wal` | `InOrderCommitBarrier::complete_out_of_order` | 144 | 2 *(cold `grow_one` on output `Vec`s)* | 0 | 0 | 0 | 10 / 8 | 2 / 2 | 0 / 0 | 0 | Power-of-two `andl $7` wrap | **PASS** (0 `div`, 0 `lock`, 0 allocs on pre-sized outputs) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 6 symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `ring::sector::stream_sector_nt_avx2` (21 insns total — pure 4x unrolled 128B/iter `vmovups` + `vmovntdq`, 0 reads from `dst`)
```asm
stream_sector_nt_avx2:
	leaq	32(%rdi), %rax
	leaq	64(%rdi), %rcx
	leaq	96(%rdi), %rdx
	xorl	%r8d, %r8d
	.p2align	4
.LBB63_1:
	leaq	(%rdi,%r8), %r9
	vmovups	(%rsi,%r8), %ymm0
	vmovups	32(%rsi,%r8), %ymm1
	vmovups	64(%rsi,%r8), %ymm2
	vmovups	96(%rsi,%r8), %ymm3
	vmovntdq	%ymm0, (%r9)
	leaq	(%rax,%r8), %r9
	vmovntdq	%ymm1, (%r9)
	leaq	(%rcx,%r8), %r9
	vmovntdq	%ymm2, (%r9)
	leaq	(%rdx,%r8), %r9
	vmovntdq	%ymm3, (%r9)
	cmpq	$3968, %r8
	leaq	128(%r8), %r8
	jb	.LBB63_1
	vzeroupper
	retq
```

#### `RingSlotPool::acquire_next_slot` (26 insns total — leaf function, BMI1 `tzcntq` + `btrq`, 0 bounds checks)
```asm
probe_acquire_next_slot:
	movq	%rdi, %rax
	movq	2056(%rsi), %rcx           # slot_free_mask
	testq	%rcx, %rcx
	je	.LBB0_1
	tzcntq	%rcx, %rdx                 # O(1) BMI1 trailing_zeros() -> slot [0..63]
	btrq	%rdx, %rcx                 # clear claimed slot bit
	movq	%rcx, 2056(%rsi)
	movq	2072(%rsi), %rcx           # active_gen += 1
	incq	%rcx
	movq	%rcx, 2072(%rsi)
	movq	%rdx, 2064(%rsi)           # active_slot = slot
	movl	%edx, %edi
	shll	$5, %edi                   # slot * 32B (0 bounds checks: [RingWalSlotState; 64])
```

### Minor Low-Severity Observations
1. **Low (`zenon-wal/src/ring/sector.rs`)**: Both public `stream_sector_nt` and private `stream_sector_nt_avx2` carry `#[inline(never)]` (and similarly in the initial standalone byte-streaming wrapper), causing a 1-instruction tail-`jmp` between wrapper and kernel (replacing `#[inline(never)]` on the private `*_avx2` helpers with `#[inline]` merges them cleanly on `x86-64-v3`).
2. **Low (`zenon-wal/src/ring/barrier.rs`)**: `InOrderCommitBarrier::complete_out_of_order` emits `2x cmpq $8; jae panic_bounds_check` on `self.slots[idx]` / `self.slots[self.head]` (avoidable via `& 7` mask at index site) and per-item `RawVec::grow_one` checks on `out_durable.push(...)` (pre-reserving `out_durable.reserve(entry.tx_handles.len())` removes the inner-loop check and stack scratch copies).

---

## CoreClock & SPSC Lane Dispatch & PaxManifest (`zenon-core/src/sys/`, `zenon-storage`) — x86-64-v3 ASM Audit

### Reproduction Commands & Methodology
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-core --release --lib -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-storage --release --lib -- --emit asm
```
Audited artifacts: `target/release/deps/zenon_core-*.s` (`clock::core_clock_coarse_ns_asm`, `clock::core_clock_rdtscp_asm`), `target/release/deps/zenon_storage-*.s` (`pax_store::decode_manifest`), and an out-of-tree isolated `#[inline(never)]` probe compiled with identical flags (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `codegen-units = 1`, `panic = "abort"`) for `#[inline] lanes::FrontlineLaneHandle::dispatch`.

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | Cold Deallocs / Drops | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-core` | `clock::core_clock_rdtscp_asm` | 4 | 0 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `rdtscp`, `shlq $32`, `orq`, `retq` | **PASS** (4 insns `< 10`, 0 alloc, 0 spill, 0 `lock`) |
| `zenon-core` | `clock::core_clock_coarse_ns_asm` | 26 | 0 | 0 | 0 | 1 *(vDSO `CLOCK_MONOTONIC_COARSE = 6`)* | 0 | 0 / 2 *(`timespec`)* | 1 / 0 | 0 / 0 | 0 | `movl $6, %edi; callq *clock_gettime`, BMI1 `andnq`, `mulq` | **PASS** (vDSO coarse clock, 0 alloc, 0 `lock`, 0 register spills) |
| `zenon-core` | `lanes::FrontlineLaneHandle::dispatch` *(probe)* | 33 *(18 on fast path)* | 0 | 1 *(cold full-ring `PathBuf` drop)* | 0 | 0 | 0 | 0 / 0 | 0 / 2 *(32B AVX2 task copy)* | 0 / 0 | 0 | Pure TSO `movq` Acquire/Release, 1x 32B `vmovups` copy, 0 bounds checks | **PASS** (lock-free SPSC push, 0 alloc, 0 `lock`, 0 spill) |
| `zenon-storage` | `pax_store::decode_manifest` | 292 | 7 *(6 cold `Err` + 1 `grow_one`)* | 0 | 0 | 0 | 0 | 9 / 15 | 0 / 18 | 0 / 0 | 0 | Inline `crc32q` (8B/iter) + `crc32b`, 0 `serde_json`, linear 40B scan | **PASS** (inline `crc32q`, 0 JSON parsing, bounded linear scan, 0 `div`, 0 `lock`) |

*Note:* `audit_asm.py` reported `0` explicit `syscall` instructions across all 4 symbols. In `core_clock_coarse_ns_asm`, the `2R` stack reads are reading the `libc::timespec { tv_sec, tv_nsec }` out-struct filled by vDSO `clock_gettime(CLOCK_MONOTONIC_COARSE)` (`0` register spills). In `decode_manifest`, the `Vec<PaxManifestEntry>` is allocated upfront via `RawVecInner::try_allocate_in(entry_count)` alongside `6` cold `Err(ZenonError::Corruption(String))` allocs and `1` unreachable/cold `RawVec::grow_one` check.

### Key Verified x86-64-v3 Instruction Excerpts

#### `clock::core_clock_rdtscp_asm` (4 instructions total — exact `rdtscp` + `shlq $32` + `orq`)
```asm
_RNvNtCs3QOJn3IxQng_10zenon_core5clock21core_clock_rdtscp_asm:
	rdtscp
	shlq	$32, %rdx
	orq	%rdx, %rax
	retq
```

#### `lanes::FrontlineLaneHandle::dispatch` (18-insn fast path — lock-free SPSC, 0 `lock`, 0 bounds checks, 1x 32B AVX2 copy)
```asm
probe_frontline_dispatch:
	movq	(%rdi), %rax               # Arc<SpscRing<LogisticsTask>>
	movq	128(%rax), %rcx            # tail (Relaxed, cache line 2)
	movq	64(%rax), %rdx             # head (Acquire, cache line 1)
	movq	%rcx, %rdi
	subq	%rdx, %rdi
	movq	192(%rax), %rdx            # mask
	leaq	1(%rdx), %r8               # capacity
	cmpq	%r8, %rdi
	jae	.LBB0_2                    # ring full (cold)
	movq	200(%rax), %rdi            # buf.as_ptr() — zero bounds check
	andq	%rcx, %rdx
	shlq	$5, %rdx                   # idx * 32B
	vmovups	(%rsi), %ymm0              # 32B AVX2 task copy
	vmovups	%ymm0, (%rdi,%rdx)
	incq	%rcx
	movq	%rcx, 128(%rax)            # tail (Release) — pure TSO movq
	movb	$1, %al
	vzeroupper
	retq
```

#### `pax_store::decode_manifest` — Inline Hardware `crc32q` / `crc32b` (0 GOT calls, 0 JSON)
```asm
.LBB223_6:
	crc32q	(%rsi,%r9), %rcx           # 8B/iter hardware CRC32C
	addq	$8, %r9
	cmpq	%r9, %r8
	jne	.LBB223_6
...
.LBB223_10:
	xorl	%eax, %ecx                 # !(calc) ^ stored == 0xFFFF_FFFF
	cmpl	$-1, %ecx
	je	.LBB223_11
```

### Minor Low-Severity Observation (`zenon-storage/src/pax_store.rs:324-344`)
- **Low (`decode_manifest`)**: The 40-byte entry decode loop indexes `payload[off..off+4]` through `payload[off+32..off+40]` as 6 separate slices, emitting 6 redundant bounds checks per entry (`.LBB223_22`) plus a cold `RawVec::grow_one` check. Iterating `payload[MANIFEST_HEADER_BYTES..].as_chunks::<40>().0` and `.collect()`ing removes all 6 per-entry bounds checks and the inner-loop `grow_one` check.

---

## UDS ZCTL Frame Codec (`zenon-transport/src/uds/`) — x86-64-v3 ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-transport --release --lib -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_transport-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-transport` | `uds::proto::encode_ctl_frame` | 148 | 3 *(cold `Vec::reserve` + 1 cold `format_inner`)* | 0 | 0 | 0 | 9 / 4 *(cold paths only)* | 0 / 0 | 0 / 0 | 0 | 2x `crc32q` + 5x `crc32b` (inline, reg-SROA'd hdr) | **PASS** (inline `crc32q`, 0 GOT calls, 0 `div`, 0 `lock`, 0 allocs on pre-sized `out`) |
| `zenon-transport` | `uds::proto::decode_ctl_frame` | 107 | 0 *(1 cold `format_inner`)* | 0 | 0 | 0 | 13 / 3 *(cold `format!` + hdr sret)* | 0 / 0 | 0 / 0 | 0 | 2x `crc32q` + 5x `crc32b` (inline) | **PASS** (inline `crc32q`, 0 GOT calls, 0 happy-path allocs, 0 `div`, 0 `lock`) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions for both symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `uds::proto::encode_ctl_frame` — Register-SROA'd 16B Header + Inline `crc32q` (0 GOT calls)
```asm
	movl	$4294967295, %r13d
	crc32q	%rbp, %r13                 # header [0..8] directly from reg (SROA'd hdr)
	crc32b	%r8b, %r13d                # header [8..12] payload_len bytes
	crc32b	%r15b, %r13d
	crc32b	%r12b, %r13d
	xorl	%eax, %eax
	crc32b	%al, %r13d
	...
.LBB32_3:
	crc32q	(%rcx,%rsi), %r13          # payload 8B/iter
	addq	$8, %rsi
	cmpq	%rsi, %rax
	jne	.LBB32_3
```

#### `uds::proto::decode_ctl_frame` — Zero-Copy Payload Slice + Inline `crc32q` (0 GOT calls)
```asm
.LBB31_5:
	movl	$4294967295, %esi
	movq	%r14, %r9
	crc32q	(%r14), %rsi               # header [0..8]
	crc32b	8(%r14), %esi              # header [8..12] unrolled
	crc32b	9(%r14), %esi
	crc32b	10(%r14), %esi
	crc32b	11(%r14), %esi
	...
.LBB31_7:
	crc32q	(%rdi,%r11), %rsi          # payload 8B/iter
	addq	$8, %r11
	cmpq	%r11, %r10
	jne	.LBB31_7
```

### Minor Low-Severity Observation (`zenon-transport/src/uds/proto.rs:192`)
- **Low (`decode_ctl_frame` -> `parse_ctl_header`)**: `parse_ctl_header` lacks `#[inline]`, so `decode_ctl_frame` calls `parse_ctl_header@GOTPCREL(%rip)` across a 40-byte stack sret slot (`16..40(%rsp)`). Adding `#[inline]` to `parse_ctl_header` folds it directly into `decode_ctl_frame` without the GOT call or sret copy.

---

## Namespace Binary Search & Hex Fanout (`zenon-storage/src/namespace/`, `zenon-identity`) — x86-64-v3 ASM Audit

### Reproduction Commands
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-storage --release --lib -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-identity --release --lib -- --emit asm
```
Audited artifacts: `target/release/deps/zenon_storage-*.s` and `target/release/deps/zenon_identity-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Stack Bytes | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-storage` | `namespace::namespace_fanout_bucket_asm` | 4 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `movl`, `shrl $8`, `movl`, `retq` | **PASS** (4 insns, 0B stack, 0 `div`, 0 alloc) |
| `zenon-storage` | `namespace::check_quota_ram_asm` | 6 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `addq`, `cmovaeq`, `cmpq`, `setbe` | **PASS** (6 insns, branchless saturated add+cmp, 0 alloc) |
| `zenon-storage` | `namespace::decode_registry_bin` | 417 | 248 B *(6 pushes + 200B)* | 13 *(11 cold `Err`, 1 `name: String`, 1 cold `grow_one`)* | 0 | 0 | 0 | 19 / 26 | 0 / 38 | 0 / 0 | 0 | Inline `crc32q` (8B/iter) + `crc32b`, 0 JSON, 62B binary scan | **PASS** (inline `crc32q`, 0 `div`, 0 `lock`, compact binary boot) |
| `zenon-identity` | `types::role_id_is_ns_scoped_asm` | 3 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `movzwl`, `shrl $15`, `retq` | **PASS** (3 insns, branchless bit-15 test, 0 alloc) |
| `zenon-identity` | `store::resolve_ns_binding_binary_search_asm` | 52 | 24 B *(3 pushes)* | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Branchless `cmovel`/`cmovneq` bsearch over 12B stride, 0 fallback | **PASS** (0 alloc, 0 spill, 0 fallback branch, 0 `lock`) |
| `zenon-identity` | `store::check_base_perm_asm` *(re-verify)* | 6 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Branchless BMI1 `andnq` + `xorq`/`orq`/`sete` | **PASS** (zero regression vs RBAC audit: identical 6 insns) |

*Note:* `audit_asm.py` reported `0` explicit `syscall` instructions across all 6 symbols and `0` cold deallocs on all 5 hot-path symbols (`1` cold `drop_in_place` cleanup on error in `decode_registry_bin`).

### Key Verified x86-64-v3 Instruction Excerpts

#### `namespace_fanout_bucket_asm` (4 insns), `check_quota_ram_asm` (6 insns), `role_id_is_ns_scoped_asm` (3 insns), `check_base_perm_asm` (6 insns)
```asm
namespace_fanout_bucket_asm:       # 4 insns, 0B stack, 0 div
	movl	%edi, %eax
	shrl	$8, %eax               # hi = (ns_id >> 8) & 0xFF (returned in %al)
	movl	%edi, %edx             # lo = ns_id & 0xFF (returned in %dl)
	retq

check_quota_ram_asm:               # 6 insns, 0B stack, branchless saturated add + cmp
	addq	%rsi, %rdi
	movq	$-1, %rax
	cmovaeq	%rdi, %rax             # saturate to u64::MAX on carry
	cmpq	%rdx, %rax             # <= limit
	setbe	%al
	retq

role_id_is_ns_scoped_asm:          # 3 insns, 0B stack
	movzwl	%di, %eax
	shrl	$15, %eax              # bit 15
	retq

check_base_perm_asm:               # 6 insns, 0B stack (bit-for-bit identical to RBAC audit)
	xorq	16(%rdi), %rsi
	movq	24(%rdi), %rax
	andnq	%rdx, %rax, %rax       # BMI1 ANDN
	orq	%rsi, %rax
	sete	%al
	retq
```

#### `resolve_ns_binding_binary_search_asm` (52 insns, 0 alloc, 0 spill — branchless 12B-stride exact `(user_id, ns_id)` search, zero fallback)
```asm
.LBB192_3:
	movq	%rax, %r9
	movq	%r8, %r10
	shrq	%r10
	addq	%r10, %rax
	leaq	(%rax,%rax,2), %r11        # idx * 3 (x4 = 12B UserNsBinding stride)
	xorl	%ebx, %ebx
	cmpl	%ecx, 4(%rdi,%r11,4)       # b.ns_id > target_ns_id
	seta	%bl
	xorl	%ebp, %ebp
	cmpl	%edx, (%rdi,%r11,4)        # b.user_id > user_id
	seta	%bpl
	cmovel	%ebx, %ebp                 # composite (user_id, ns_id) order
	testb	%bpl, %bpl
	cmovneq	%r9, %rax                  # branchless midpoint step
	subq	%r10, %r8
	cmpq	$1, %r8
	ja	.LBB192_3
```

### Minor Low-Severity Observations
1. **Low (`zenon-identity/src/store/users.rs`, `resolve_ns_binding_binary_search_asm`)**: Indexing `Some(bindings[idx].role_id)` after `binary_search_by_key().ok()?` emits 1 cold `cmpq %rsi, %rax; jae panic_bounds_check` (`.LBB192_12`) and an alignment `pushq %rax`. Using `bindings.get(idx).map(|b| b.role_id)` eliminates the panic stub completely.
2. **Low / Boot-Path Note (`zenon-storage/src/namespace/registry.rs`, `decode_registry_bin`)**: While the `Vec<NamespaceMeta>` container is allocated once upfront via `Vec::with_capacity(count)` and verified by inline hardware `crc32q` (8B/iter) with zero JSON parsing, each entry's `name: String` allocates via `__rust_alloc` + `memcpy` (100k separate small heap allocs on a 100k-NS cold boot). Completely fine for cold startup; a fixed inline name or flat string arena would collapse 100k boot allocs to 1 if cold-boot latency ever becomes a bottleneck.

---

## Local CoW & NT-Chunk Backup Framing (`zenon-backup`, `zenon-identity`) — x86-64-v3 ASM Audit

### Reproduction Commands
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-backup --release --lib -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-identity --release --lib -- --emit asm
```
Audited artifacts: `target/release/deps/zenon_backup-*.s` and `target/release/deps/zenon_identity-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Stack Bytes | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-backup` | `format::nt_stage_backup_chunk_asm` | 68 | 16 B *(2 pushes)* | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 5 | 0 / 0 | 0 | `testb $63`, **inline 4x `vmovups` + 4x `vmovntdq` (128B/iter) + 32B `vmovntdq` tail + `sfence`** (`0` GOT calls) | **PASS** (pure inline AVX2 `vmovntdq` + `sfence`, 0 alloc, 0 spill, 0 `div`, 0 `lock`) |
| `zenon-backup` | `format::zbk_parse_footer_asm` | 31 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `cmpq` `ZBK1_END` + fully unrolled **7x `crc32q`** + **4x `crc32b`** + `xorl`/`cmpl $-1` | **PASS** (31-insn loop-free leaf fn, 0B stack, 0 alloc, 0 spill, 0 `div`, 0 `lock`) |
| `zenon-identity` | `store::resolve_ns_binding_binary_search_asm` *(post-polish)* | 53 | 0 B *(0/1-elem)* / 16 B *(loop)* | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Shrink-wrapped branchless `cmovel`/`cmovneq` 12B-stride bsearch, **0 panic stubs** | **PASS** (`panic_bounds_check` eliminated; stack 24B → 0B/16B, 0 alloc, 0 `lock`) |
| `zenon-identity` | `store::check_base_perm_asm` *(re-verify w/ `BACKUP_ADMIN`)* | 6 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Branchless BMI1 `andnq` + `xorq`/`orq`/`sete` | **PASS** (zero regression: identical 6 insns covering `1 << 41`) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 4 symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `format::zbk_parse_footer_asm` (31 insns, 0B stack — loop-free unrolled 7x `crc32q` + 4x `crc32b`, zero memory re-reads)
```asm
_RNvNtCsjsf2lCmsSLH_12zenon_backup6format20zbk_parse_footer_asm:
	movq	%rdi, %rax
	movabsq	$4921947717913756250, %rcx   # "ZBK1_END"
	cmpq	%rcx, (%rsi)
	jne	.LBB212_3
	movl	$4294967295, %r8d
	crc32q	%rcx, %r8                    # [0..8] hashed directly from magic reg
	movq	8(%rsi), %rcx                # index_offset (reused for return)
	movq	16(%rsi), %rdx               # index_len (reused for return)
	crc32q	%rcx, %r8                    # [8..16]
	crc32q	%rdx, %r8                    # [16..24]
	movq	24(%rsi), %rdi               # chunk_count (reused for return)
	crc32q	%rdi, %r8                    # [24..32]
	crc32q	32(%rsi), %r8                # [32..40]
	crc32q	40(%rsi), %r8                # [40..48]
	crc32q	48(%rsi), %r8                # [48..56]
	crc32b	56(%rsi), %r8d               # [56..60]
	crc32b	57(%rsi), %r8d
	crc32b	58(%rsi), %r8d
	crc32b	59(%rsi), %r8d
	xorl	60(%rsi), %r8d               # !(calc) ^ stored == 0xFFFF_FFFF
	cmpl	$-1, %r8d
	je	.LBB212_4
```

#### `format::nt_stage_backup_chunk_asm` (68 insns — pure inline 4x unrolled 128B/iter `vmovups` + `vmovntdq` + `sfence`, zero GOT calls)
```asm
_RNvNtCsjsf2lCmsSLH_12zenon_backup6format25nt_stage_backup_chunk_asm:
	testb	$63, %dil                    # 64-byte alignment check
...
	vmovups	(%rdx,%rsi), %ymm0
	vmovups	32(%rdx,%rsi), %ymm1
	vmovups	64(%rdx,%rsi), %ymm2
	vmovups	96(%rdx,%rsi), %ymm3
	vmovntdq	%ymm0, (%rax)            # bypass L1/L2/L3 cache (WC streaming store)
	vmovntdq	%ymm1, (%rax)
	vmovntdq	%ymm2, (%rax)
	vmovntdq	%ymm3, (%rax)
...
	sfence                               # drain WC buffers before DMA/readback
```

### Non-Temporal Streaming Ownership
- Each write-once workflow owner (`zenon-wal/src/ring/sector.rs` and `zenon-backup/src/format.rs`) owns its own inline AVX2 `vmovntdq` + `sfence`, eliminating cross-crate GOT calls cleanly.

---

## ZNW1 Wire Framing & AVX2 Columnar Sum (`zenon-transport/src/native/rows/`) — x86-64-v3 ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-transport --release --lib -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_transport-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Stack Bytes | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-transport` | `native::header::encode_znw1_header_asm` | 53 *(19 on kTLS fast path)* | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `testb $8, %r8b; je` (skips CRC32C on kTLS) + inline **4x `crc32q`** + **5x `crc32b`** | **PASS** (0B stack, 0 alloc, 0 `div`, 0 `lock`, kTLS CRC skip + inline `crc32q`) |
| `zenon-transport` | `native::header::decode_znw1_header_asm` | 29 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | `cmpl $1515083569`, `cmpb $17` (`op 1..=18`), `cmpl $32736` (`payload <= 32,736`) | **PASS** (29-insn leaf fn, 0B stack, 0 alloc, 0 `div`, 0 `lock`, 0 bounds) |
| `zenon-transport` | `native::rows::decode_znw1_chunk_meta_asm` | 16 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Packed 64-bit register return (`%rax`) | **PASS** (16-insn leaf fn, 0B stack, 0 alloc, 0 `div`, 0 `lock`, 0 bounds) |
| `zenon-transport` | `native::rows::decode_znw1_i64_col_sum_asm` *(post-fix)* | 160 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **Memory-fused dual-acc AVX2 `2x vpaddq` (8× `i64`/iter = 64B/iter)**, `0` GOT calls, `0` panic stubs | **PASS** (AVX2 `vpaddq`, 0 alloc, 0 `div`, 0 `lock`, 0 spill, 0 bounds) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 4 symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `encode_znw1_header_asm` (53 insns total / 19 insns on kTLS `FLAG_CRC32C == 0` fast path, 0B stack)
```asm
	movl	%edx, 24(%rcx)             # payload_len
	xorl	%eax, %eax                 # csum = 0
	testb	$8, %r8b                   # NativeFlags::CRC32C (1 << 3)
	je	.LBB83_8                       # kTLS fast path -> skip CRC32C completely!
	...
	movl	$4294967295, %eax
	crc32q	(%rcx), %rax               # header [0..8]
	crc32q	8(%rcx), %rax              # header [8..16]
	crc32q	%rdi, %rax                 # header [16..24] (tx_id from reg)
	crc32b	%dl, %eax                  # header [24..28] (payload_len from reg)
	crc32b	%r10b, %eax
	crc32b	%r9b, %eax
	crc32b	%r8b, %eax
	...
.LBB83_3:
	crc32q	(%rsi,%r8), %rax           # payload 8B/iter
	addq	$8, %r8
	cmpq	%r8, %rdi
	jne	.LBB83_3
	...
.LBB83_8:
	movl	%eax, 28(%rcx)
	retq
```

#### `decode_znw1_header_asm` (29 insns, 0B stack) & `decode_znw1_chunk_meta_asm` (16 insns, 0B stack)
```asm
decode_znw1_header_asm:                # magic + op 1..=18 + payload_len <= 32,736
	movq	%rdi, %rax
	cmpl	$1515083569, (%rsi)        # ZNW1_MAGIC (0x5A4E_5731)
	jne	.LBB82_4
	movzbl	12(%rsi), %ecx
	leal	-1(%rcx), %edx
	cmpb	$17, %dl                   # op in 1..=18
	ja	.LBB82_4
	movl	24(%rsi), %edx
	cmpl	$32736, %edx               # payload_len <= ZNW1_MAX_PAYLOAD (32,736)
	jbe	.LBB82_6

decode_znw1_chunk_meta_asm:            # 16 insns, packs Option<(u16, u32, bool)> into %rax
	movabsq	$562949953421312, %rax     # None discriminant (2 << 48)
	cmpq	$7, %rsi
	jb	.LBB76_3
	movzbl	6(%rdi), %ecx
	cmpb	$1, %cl
	ja	.LBB76_3
	movl	2(%rdi), %edx              # row_count
	movzwl	(%rdi), %esi               # col_count
	shlq	$32, %rsi
	xorl	%eax, %eax
	cmpb	$1, %cl
	sete	%al
	shlq	$48, %rax
	orq	%rdx, %rax
	orq	%rsi, %rax
.LBB76_3:
	retq
```

### Columnar Sum Post-Audit Optimization Resolved (`crates/zenon-transport/src/native/rows/columnar.rs`)
- **WIRE-1 & WIRE-2 Fixed & Re-Verified (`audit_asm.py`):** Replaced scalar loop with explicit AVX2 dual-accumulator `sum_i64_le_avx2` + shared `#[inline(always)]` `parse_chunk_meta` + `.get()` bounds-safe indexing -> emitted **`vpaddq -32(%rax,%rsi), %ymm1, %ymm1` + `vpaddq (%rax,%rsi), %ymm0, %ymm0`** (8× `i64`/iter), **`0` GOT calls**, **`0` `panic_bounds_check` stubs**, **`0` spills**, **`0` allocs**!

---

## Native Auto-ID Codecs (`BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID`) — x86-64-v3 ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-core --release --lib -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_core-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Stack Bytes | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :--- | :--- |
| `zenon-core` | `auto_id::next_snowflake_asm` | 35 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 1 *(`lock cmpxchgq`)* | BMI2 **`bzhiq`** (41-bit mask) + single **`lock cmpxchgq`** CAS loop | **PASS** (35-insn leaf fn, 0B stack, 0 mutex, 0 alloc, 0 `div`, 0 syscall) |
| `zenon-core` | `auto_id::format_uuid_36_asm` *(post-fix)* | 134 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | Fully unrolled `HEX_LOWER` 16B LUT, **0 branches, 0 bounds checks** | **PASS** (0B stack, 0 branches, 0 bounds, 0 alloc, 0 `div`, 0 `lock`, 0 spill) |
| `zenon-core` | `auto_id::encode_ulid_26_asm` | 130 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | **`2x movbeq`** + 100% unrolled 26-char `CROCKFORD_ENC` LUT, **0 branches** | **PASS** (0B stack, 0 branches, 0 bounds, 0 alloc, 0 `div`, 0 `lock`) |
| `zenon-core` | `auto_id::decode_ulid_26_asm` *(post-fix)* | 251 | 0 B *(red-zone)* | 0 | 0 | 0 | 0 | 1 / 2 | 0 / 0 | 0 / 0 | 0 | Fully unrolled 26-char `CROCKFORD_DEC` LUT, **1 branch (`err \|= d`)**, **0 bounds checks** | **PASS** (26 branches collapsed to 1, 0 alloc, 0 `div`, 0 `lock`, 0 bounds) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 4 symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `auto_id::next_snowflake_asm` (35 insns, 0B stack — BMI2 `bzhiq` + single `lock cmpxchgq` CAS loop)
```asm
_RNvNtCsVLv66h0YYr_10zenon_core7auto_id18next_snowflake_asm:
	xorl	%eax, %eax
	movabsq	$1735689600000, %rcx       # ZENON_EPOCH_MS
	subq	%rcx, %rsi
	cmovaeq	%rsi, %rax
	movb	$41, %sil
	bzhiq	%rsi, %rax, %r8            # BMI2 zero high bits >= 41
	movq	(%rdi), %rax               # state.load(Relaxed)
	jmp	.LBB81_4
...
.LBB81_3:
	movq	%rcx, %r10
	shlq	$12, %r10
	orq	%r9, %r10
	lock		cmpxchgq	%r10, (%rdi)   # single lock-free CAS
	je	.LBB81_8
```

#### `auto_id::encode_ulid_26_asm` (130 insns, 0B stack — `movbeq` + branchless unrolled Base32 LUT)
```asm
_RNvNtCsVLv66h0YYr_10zenon_core7auto_id18encode_ulid_26_asm:
	movbeq	8(%rdi), %rax              # x86-64-v3 hardware big-endian 64-bit load (lo)
	movbeq	(%rdi), %rdx               # x86-64-v3 hardware big-endian 64-bit load (hi)
	movq	%rdx, %rdi
	shrq	$61, %rdi
	leaq	CROCKFORD_ENC(%rip), %rcx
	movzbl	(%rdi,%rcx), %edi
	movb	%dil, (%rsi)
```

### Native Auto-ID Post-Audit Optimization Resolved (`crates/zenon-core/src/types/auto_id.rs`)
- **AUTO-1 & AUTO-2 Fixed & Re-Verified (`audit_asm.py`):** Fixed hyphen slots in `format_uuid_36_asm` eliminated all 3 `panic_bounds_check` stubs, all inner branches, and the stack push (**0 B stack, 0 branches, 0 spills**); accumulating `err |= d` in `decode_ulid_26_asm` collapsed 26 branches to 1 single check and removed the 14 red-zone byte spills.

---

## Core SQL Vocabulary LUT & Division-Free Hashing (`zenon-core/src/types/vocab.rs`) — x86-64-v3 ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-core --release --lib -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_core-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Stack Bytes | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | GOT / Panic Stubs | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :---: | :--- | :--- |
| `zenon-core` | `vocab::fast_range_asm` | 3 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | BMI2 **`mulxq %rdi, %rax, %rax`** | **PASS** (3 insns, 0B stack, 0 `div`, 0 alloc) |
| `zenon-core` | `vocab::fast_hash_u64_asm` | 14 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | **2× `imulq`** + `shrq`/`xorq` (splitmix64) | **PASS** (14-insn branchless leaf fn, 0B stack, 0 `div`, 0 alloc) |
| `zenon-core` | `vocab::fast_hash_bytes_asm` | 54 | 8 B *(1 push)* | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | Dual-lane **`2× crc32q`** + **`2× crc32b`** + **`5× imulq`** + `movzbl` | **PASS** (inline SSE4.2 dual-lane CRC32C, 0 GOT, 0 `div`, 0 alloc) |
| `zenon-core` | `vocab::lookup_keyword_lut_asm` *(post VOCAB-1/VOCAB-2)* | 47 | 0 B | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | `movzbl` 26-letter LUT + `btq` empty-letter bitmask + single-side fold | **PASS** (47-insn leaf fn, 0B stack, 0 GOT, 0 panics, 0 `div`, 0 alloc) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops, `0` explicit `syscall` instructions, and **`0` `div`/`idiv`/`divq`/`idivq`** instructions across all 4 symbols.

### Key Verified x86-64-v3 Instruction Excerpts

#### `vocab::fast_range_asm` (3 insns, 0B stack — single BMI2 `mulxq` Lemire fast-range)
```asm
_RNvNtCsVLv66h0YYr_10zenon_core5vocab14fast_range_asm:
	movq	%rsi, %rdx
	mulxq	%rdi, %rax, %rax           # (hash * buckets) >> 64 in 1 BMI2 insn, 0 divq
	retq
```

#### `vocab::fast_hash_u64_asm` (14 insns, 0B stack — branchless splitmix64 `imulq`)
```asm
_RNvNtCsVLv66h0YYr_10zenon_core5vocab17fast_hash_u64_asm:
	movq	%rdi, %rax
	shrq	$30, %rax
	xorq	%rdi, %rax
	movabsq	$-4658895280553007687, %rcx
	imulq	%rax, %rcx
	movq	%rcx, %rax
	shrq	$27, %rax
	xorq	%rcx, %rax
	movabsq	$-7723592293110705685, %rcx
	imulq	%rax, %rcx
	movq	%rcx, %rax
	shrq	$31, %rax
	xorq	%rcx, %rax
	retq
```

#### `vocab::fast_hash_bytes_asm` (54 insns — dual-lane inline SSE4.2 `crc32q` + golden-ratio `imulq`)
```asm
.LBB73_2:
	movq	(%rdi,%r11), %rbx          # 8B word load
	crc32q	%rbx, %rdx                 # lane 1 hardware CRC32C
	imulq	%rcx, %rbx                 # word * GOLDEN
	crc32q	%rbx, %r8                  # lane 2 independent hardware CRC32C
	addq	$8, %r11
	cmpq	%r11, %r10
	jne	.LBB73_2
```

### Vocabulary LUT Post-Audit Optimizations Resolved (`crates/zenon-core/src/types/vocab.rs`)
- **VOCAB-1 & VOCAB-2 Fixed & Re-Verified (`audit_asm.py`):** Replacing `&KEYWORD_ENTRIES[start..start+count]` with `KEYWORD_ENTRIES.get(...)` and switching `eq_ignore_ascii_case` to single-side `a.to_ascii_uppercase() == b` reduced `lookup_keyword_lut_asm` from **61 → 47 insns (-23%)**, **8 B → 0 B stack** (`0` pushes, pure leaf function), **1 → 0 GOT calls**, **1 → 0 panic stubs** (`0` allocs, `0` spills, `0` `div`, `0` `lock`), folding the inner byte compare directly against memory (`cmpb (%r8,%r9), %r11b`).

---

## Core-Partition Routing & Batch Slice Planning (`zenon-core/src/algo/partition.rs`) — x86-64-v3 ASM Audit

### Reproduction Command
```bash
cd /home/phucle/Desktop/zenon
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-core --release --lib -- --emit asm
```
Audited target artifact: `target/release/deps/zenon_core-*.s` (`rustc 1.98.0 (88d9e12ae 2026-08-18)`, `-C target-cpu=x86-64-v3`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`).

### Directly Measured `audit_asm.py` Table

Each row matched **exactly 1 function symbol** in `audit_asm.py --json`.

| Crate | Symbol | Insns | Stack Bytes | Heap Allocs | `div` / `idiv` | Clock Calls | Stack Probes | Spills (W / R) | Vector Ops (Aligned / Unaligned) | Indirect (`jmp*` / `call*`) | `lock` Atomics | GOT / Panic Stubs | Verified Hardware Ops | Verdict |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: | :---: | :--- | :--- |
| `zenon-core` | `route_core_by_key_asm` *(post PART-1)* | 24 | 0 B | 0 | **0** | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | **3× `imulq`** + splitmix64 + BMI2 **`mulxq %rax, %rax, %rax`** | **PASS** (24-insn leaf fn, 0B stack, 0 GOT, 0 `div`, 0 alloc, 0 panic) |
| `zenon-core` | `route_core_by_bytes_asm` *(post PART-1)* | 78 | 0 B *(<=1 core)* / 32 B *(loop)* | 0 | **0** | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | Dual-lane **`2× crc32q`** + **`2× crc32b`** + **`8× imulq`** + BMI2 **`mulxq`** | **PASS** (0 GOT, 0 `div`, 0 alloc, 0 panic, 0 spill, 0 `lock`) |
| `zenon-core` | `compute_batch_slice_asm` *(once per batch — cold setup)* | 30 | 0 B | 0 | 2 *(`divq` / fast 32-bit `divl`)* | 0 | 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 | 0 / 0 | Single `divl`/`divq` (quot+rem) + branchless `adcq`/`cmovbq` | **PASS** (30-insn leaf fn, 0B stack, 0 alloc, 0 GOT, 0 panic; cold per-batch setup, NOT per-row) |

*Note:* `audit_asm.py` reported `0` cold deallocs/drops and `0` explicit `syscall` instructions across all 3 symbols. Both per-key/per-row routing functions (`route_core_by_key_asm`, `route_core_by_bytes_asm`) and their callees (`fast_hash_u64_asm`, `fast_hash_bytes_asm`, `fast_range_asm`) emit **strictly `0` `div`/`idiv`/`divq`/`idivq`** instructions. `compute_batch_slice_asm` runs once per batch slice setup (never per-row), returning both `(base, rem)` from a single division (`divl` when `< 2^32`, `divq` otherwise) with zero allocations, zero panic stubs, and zero GOT calls.

### Key Verified x86-64-v3 Instruction Excerpts

#### `route_core_by_key_asm` (24 insns, 0B stack, 0 GOT, 0 `div` — fully inlined `imulq` + splitmix64 + BMI2 `mulxq`)
```asm
route_core_by_key_asm:
	cmpq	$2, %rdx
	jae	.LBB171_2
	xorl	%eax, %eax
	retq
.LBB171_2:
	movq	%rdx, %rax
	movl	%edi, %ecx
	movabsq	$-7046029254386353131, %rdx   # GOLDEN_RATIO_64
	imulq	%rcx, %rdx
	xorq	%rsi, %rdx
	movq	%rdx, %rcx
	shrq	$30, %rcx
	xorq	%rdx, %rcx
	movabsq	$-4658895280553007687, %rdx
	imulq	%rcx, %rdx
	movq	%rdx, %rcx
	shrq	$27, %rcx
	xorq	%rdx, %rcx
	movabsq	$-7723592293110705685, %rsi
	imulq	%rcx, %rsi
	movq	%rsi, %rdx
	shrq	$31, %rdx
	xorq	%rsi, %rdx
	mulxq	%rax, %rax, %rax              # BMI2 Lemire fast_range, 0 divq
	retq

compute_batch_slice_asm:               # cold once-per-batch setup (0B stack, 0 panic, 0 GOT)
	...
.LBB169_3:                             # fast 32-bit divl path when (total_items | num_workers) < 2^32
	xorl	%edx, %edx
	divl	%esi                       # single div yields both base (%rax) and rem (%rdx)
.LBB169_5:
	cmpq	%rdx, %rcx                 # worker_idx < rem -> CF
	movq	%rax, %rsi
	adcq	$0, %rsi                   # len = base + (worker_idx < rem)
	imulq	%rcx, %rax                 # worker_idx * base
	cmpq	%rcx, %rdx
	cmovbq	%rdx, %rcx                 # min(worker_idx, rem)
	addq	%rax, %rcx                 # start
	movq	%rcx, %rax
	movq	%rsi, %rdx
	retq
```

### Partition Routing Post-Audit Optimization Resolved (`crates/zenon-core/src/{types/vocab.rs, algo/partition.rs}`)
- **PART-1 Fixed & Re-Verified (`audit_asm.py`):** Exposing `#[inline(always)]` `fast_hash_u64`, `fast_range`, `fast_hash_bytes`, and `route_core_by_key` fused `route_core_by_key_asm` into a **24-insn leaf function (0 B stack, 0 GOT calls, 0 `div`, 0 panics, 0 spills)** ending in BMI2 `mulxq %rax, %rax, %rax`, and fused `route_core_by_bytes_asm` into **78 insns (0 GOT calls — down from 4 total across the chain, 0 `div`, 0 panics, 0 spills)** with inline dual-lane SSE4.2 `crc32q` + BMI2 `mulxq`. `compute_batch_slice_asm` remains **30 insns, 0 B stack, 0 alloc, 0 GOT, 0 panics**.

---

## Flat Hash Join & L2-Targeted Prefetch

### Build Configuration & Scope
- **Toolchain:** `rustc 1.98.0 (88d9e12ae 2026-08-18)`
- **Target & Profile:** `RUSTFLAGS="-C target-cpu=x86-64-v3"`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`
- **Reproduction:** `RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc --release -p zenon-worker --lib -- --emit=asm`
- **Audited Source:** `crates/zenon-worker/src/exec/join/hash_table.rs` (re-exported from `crates/zenon-worker/src/lib.rs`)
- **Assembly Artifact:** `target/release/deps/zenon_worker-c4ec38b9a5ae1127.s` (`audit_asm.py` + direct disassembly verification through `.Lfunc_end260` and `.Lfunc_end261`)

### Measured Summary Table (`audit_asm.py` + Direct Disassembly)

| Symbol | Insns | Stack Frame | Heap Allocs | `div`/`idiv` | GOT / PLT / Ext Calls | Panic Stubs | Spills (W/R) | `lock` Atomics | `prefetcht1` | `prefetcht0` | NT Stores (`vmovnt*`/`movnti`) | Verdict |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `hash_join_keys_i64_asm` | 89 | 16 B (`2x pushq`) | 0 | 0 | 0 | 0 | 0 / 0 | 0 | 0 | 0 | 0 | **PASS** |
| `probe_flat_hash_i64_l2_asm` | 285 | 48 B (`6x pushq`, +40 B red-zone) | 0 | 0 | 0 | 0 | 5 / 29 | 0 | 4 | 0 | 0 | **PASS** |

*All other `audit_asm.py` invariants for both symbols: `Cold Dealloc = 0`, `Clock Calls = 0`, `Stack Probes = 0`, `Syscalls = 0`, `Indirect Jumps = 0`, `Aligned/Unaligned Vec = 0/0`.*

### Hardware Verification Notes

- **`hash_join_keys_i64_asm` (89 insns, 16 B stack, 0 alloc, 0 `div`, 0 GOT, 0 panics, 0 spills):**
  - Pure leaf function with a 4× unrolled inline splitmix64 hot loop (`.LBB260_5`: `8x imulq` per 4 keys) and a scalar tail loop (`.LBB260_6`: `2x imulq` per key).
  - Input length clamping uses branchless `cmpq`/`cmovbq`; zero bounds checks or panic paths exist anywhere in the function.
- **`probe_flat_hash_i64_l2_asm` (285 insns, 48 B stack + 40 B red-zone, 0 alloc, 0 `div`, 0 GOT, 0 panics, 4 `prefetcht1`, 0 `prefetcht0`, 0 NT stores):**
  - Power-of-two slot table validation uses hardware `popcntq`; slot indexing uses pure bitmasking (`andq %rbp, %rax`) with zero division.
  - Emits **4** L2-targeted `prefetcht1 (%r8,%rax,4)` instructions — one inside each specialized join-mode loop (`INNER`, `LEFT`, `SEMI`, `ANTI`) — prefetching `slots[probe_hashes[i + 16] & mask]` at lookahead distance `PREFETCH_DIST = 16`.
  - Emits **0** `prefetcht0` instructions (preventing L1D cache thrashing on large hash tables) and **0** non-temporal store instructions (`vmovntdq`/`vmovntps`/`movnti`).
  - The 5 W / 29 R stack accesses are strictly callee-saved red-zone pointer reloads (`-16(%rsp)..-40(%rsp)`) and SysV stack argument loads (`56(%rsp)`, `64(%rsp)`) across the 4 specialized join-mode loops; zero heap allocations or external calls occur on any path.

### Verified Instruction Excerpts

```asm
hash_join_keys_i64_asm:                 # 89 insns, 16 B stack, 0 div, 0 GOT, 0 panic, 0 spills
.LBB260_5:                              # 4x unrolled inline splitmix64 loop
	movq	(%rdi,%rcx,8), %r11
	movq	8(%rdi,%rcx,8), %rbx
	movq	16(%rdi,%rcx,8), %r10
	movq	24(%rdi,%rcx,8), %r9
	movq	%r11, %r14
	shrq	$30, %r14
	xorq	%r11, %r14
	imulq	%rax, %r14
	...                                 # 4 keys hashed & stored to (%rdx,%rcx,8)..24(%rdx,%rcx,8)

probe_flat_hash_i64_l2_asm:             # 285 insns, 48 B stack, 0 div, 0 GOT, 0 panic
	...
	leaq	16(%r9), %rax               # PREFETCH_DIST = 16 lookahead
	cmpq	%r11, %rax
	jae	.LBB261_15
	movq	-32(%rsp), %rax             # probe_hashes.as_ptr()
	movq	128(%rax,%r9,8), %rax       # probe_hashes[i + 16]
	andq	%rbp, %rax                  # & (slot_count - 1)  (0 div)
	movq	-40(%rsp), %r8              # slots.as_ptr()
	prefetcht1	(%r8,%rax,4)            # L2-targeted prefetch (0 prefetcht0, 0 NT stores)
.LBB261_15:
	movq	%rsi, %rax
	andq	%rbp, %rax
	movq	-40(%rsp), %r8
	movl	(%r8,%rax,4), %eax          # slots[h & mask]
```
