# nng-c-sys

[![Actions Status](https://github.com/DoumanAsh/nng-c-sys/workflows/Rust/badge.svg)](https://github.com/DoumanAsh/nng-c-sys/actions)
[![Crates.io](https://img.shields.io/crates/v/nng-c-sys.svg)](https://crates.io/crates/nng-c-sys)
[![Documentation](https://docs.rs/nng-c-sys/badge.svg)](https://docs.rs/crate/nng-c-sys/)

Bindings to [nng](https://github.com/nanomsg/nng).

Version corresponds to C library.

High level bindings: [nng-c](https://github.com/DoumanAsh/nng-c)

## Features

- `http` - Builds with http code ON
- `websocket` - Builds with websocket code ON. Enables `http` alongside
- `tls` - Builds with TLS using vendored [mbedtls](./mbedtls-3.6.7)
- `tls-no-vendored` - Builds with TLS, but assume `mbedtls` is available as dynamic library in default paths (e.g. `/usr/lib64`)
- `tls-pkg-config` - Builds with TLS, but use `pkg-config` to discover `mbedtls`
- `tls-openssl` - Builds with TLS using the OpenSSL engine (system OpenSSL 3.5 or newer, located via `pkg-config`)
- `stats` - Builds with statistics collection. See [this](https://nng.nanomsg.org/man/v1.10.0/nng_stat.5.html) for details.

### TLS

NNG 2.x supports several TLS engines. This crate selects one through the
feature flags:

- `tls` (default engine) - builds the vendored mbedtls and links it together with `nng`
- `tls-no-vendored` / `tls-pkg-config` - same mbed engine, but use an installed mbedtls instead of the vendored one
- `tls-openssl` - uses the OpenSSL engine with a system OpenSSL 3.5+ found via `pkg-config`. This links `nng` against the shared OpenSSL libraries, so they must be present on the target system at run time.

The features are mutually exclusive; do not enable more than one TLS feature
at a time.

### Initialization

NNG 2.x no longer initializes itself lazily. Applications **must call
`nng_init(NULL)`** (or `nng_init` with custom parameters) before using any
other NNG API. The binding for it is exposed as `nng_c_sys::nng_init`.

## Cross compilation

### Android

Specify environment variable `ANDROID_NDK_HOME` which points too root of NDK installation where to look for toolchain file


## C code update

1. Download new version extracting only `cmake/`, `include/`, `src/`, `CMakeLists.txt` and `LICENSE.txt`
2. Ensure constants `NNG_OPT_*` end with `\0` character in [lib.rs](./src/lib.rs)
3. Due to buggy [bindgen](https://github.com/rust-lang/rust-bindgen/issues/2711) it will generate incorrect enum type. While standard doesn't mandate it to be `int`, it is most often than not is most assumed choice for developers, so you need to ensure that all `pub type Type =` definitions within enum modules are defined as `pub type Type = core::ffi::c_int` rather than `c_uint`
