# nng-c-sys

[![Actions Status](https://github.com/DoumanAsh/nng-c-sys/workflows/Rust/badge.svg)](https://github.com/DoumanAsh/nng-c-sys/actions)
[![Crates.io](https://img.shields.io/crates/v/nng-c-sys.svg)](https://crates.io/crates/nng-c-sys)
[![Documentation](https://docs.rs/nng-c-sys/badge.svg)](https://docs.rs/crate/nng-c-sys/)

Bindings to [nng](https://github.com/nanomsg/nng).

Version corresponds to C library

High level bindings: [nng-c](https://github.com/DoumanAsh/nng-c)

## Features

- `http` - Builds with http code ON
- `websocket` - Builds with websocket code ON. Enables `http` alongside
- `stats` - Builds with statistics collection. See [this](https://nng.nanomsg.org/ref/v2.1/api/stats.html) for details.
- `tls` - Enables use of TLS
    - Set `OPENSSL_ROOT_DIR` to provide `openssl` installation. Overrides any other `tls-*` feature below
    - Set `OPENSSL_USE_STATIC_LIBS` to prefer static libraries over dynamic.
    - Set `MBEDTLS_ROOT` to provide `mbedtls` installation. Overrides any other `tls-*` feature below
- `tls-openssl` - Enables preference for `openssl` as TLS fallback option which makes `nng` to lookup `openssl` with [FindOpenSSL](https://cmake.org/cmake/help/latest/module/FindOpenSSL.html)
    - Standard system paths are used to search for `openssl`
    - On unix systems `pkg-config` is automatically used
- `tls-mbedtls` - Enables preference for `mbedtls` as TLS fallback option which makes `nng` to lookup `mbedtls` with [FindMbedTLS](./nng/cmake/FindMbedTLS.cmake)
    - Standard system paths are used to search for `mbedtls`

### TLS

When `tls` feature is enabled this crate compiles vendored mbedtls to bundle it together with `nng`
To avoid that consider using alternative `tls-*` features to let cmake discover installed mbedtls

## Cross compilation

### Android

Specify environment variable `ANDROID_NDK_HOME` which points too root of NDK installation where to look for toolchain file

## C code update

1. Download new version extracting only `cmake/`, `include/`, `src/`, `CMakeLists.txt` and `LICENSE.txt`
2. Ensure constants `NNG_OPT_*` end with `\0` character in [lib.rs](./src/lib.rs)
3. Due to buggy [bindgen](https://github.com/rust-lang/rust-bindgen/issues/2711) it will generate incorrect enum type. While standard doesn't mandate it to be `int`, it is most often than not is most assumed choice for developers, so you need to ensure that all `pub type Type =` definitions within enum modules are defined as `pub type Type = core::ffi::c_int` rather than `c_uint`
