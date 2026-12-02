use std::env;
use std::path::PathBuf;
use std::process::Command;

const INCLUDE_PATH: &str = "nng/include";

#[cfg(feature = "build-bindgen")]
fn generate_lib() {
    println!("Generates bindings...");

    #[derive(Debug)]
    struct ParseCallbacks;

    impl bindgen::callbacks::ParseCallbacks for ParseCallbacks {
        fn int_macro(&self, name: &str, _value: i64) -> Option<bindgen::callbacks::IntKind> {
            if name.starts_with("NNG") {
                Some(bindgen::callbacks::IntKind::Int)
            } else {
                None
            }
        }
    }

    use std::path::PathBuf;

    const PREPEND_LIB: &'static str = "
#![no_std]
#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

pub const NNG_OPT_RECVBUF: &[u8] = b\"recv-buffer\\0\";
pub const NNG_OPT_SENDBUF: &[u8] = b\"send-buffer\\0\";
pub const NNG_OPT_RECVTIMEO: &[u8] = b\"recv-timeout\\0\";
pub const NNG_OPT_SENDTIMEO: &[u8] = b\"send-timeout\\0\";
pub const NNG_OPT_MAXTTL: &[u8] = b\"ttl-max\\0\";
pub const NNG_OPT_RECVMAXSZ: &[u8] = b\"recv-size-max\\0\";
pub const NNG_OPT_RECONNMINT: &[u8] = b\"reconnect-time-min\\0\";
pub const NNG_OPT_RECONNMAXT: &[u8] = b\"reconnect-time-max\\0\";

pub const NNG_OPT_TLS_VERIFIED: &[u8] = b\"tls-verified\\0\";
pub const NNG_OPT_TLS_PEER_CN: &[u8] = b\"tls-peer-cn\\0\";

pub const NNG_OPT_TCP_NODELAY: &[u8] = b\"tcp-nodelay\\0\";
pub const NNG_OPT_TCP_KEEPALIVE: &[u8] = b\"tcp-keepalive\\0\";
pub const NNG_OPT_BOUND_PORT: &[u8] = b\"bound-port\\0\";

pub const NNG_OPT_UDP_COPY_MAX: &[u8] = b\"udp:copy-max\\0\";
pub const NNG_OPT_UDP_CONN_RETRY: &[u8] = b\"udp:conn-retry\\0\";
pub const NNG_OPT_UDP_CONN_EXPIRE: &[u8] = b\"udp:conn-expire\\0\";
pub const NNG_OPT_UDP_MAX_PEERS: &[u8] = b\"udp:max-peers\\0\";
pub const NNG_OPT_DTLS_CONN_RATE: &[u8] = b\"dtls:conn-rate\\0\";

pub const NNG_OPT_IPC_PERMISSIONS: &[u8] = b\"ipc:permissions\\0\";
pub const NNG_OPT_IPC_OWNER: &[u8] = b\"ipc:owner\\0\";
pub const NNG_OPT_IPC_GROUP: &[u8] = b\"ipc:group\\0\";
pub const NNG_OPT_PEER_UID: &[u8] = b\"ipc:peer-uid\\0\";
pub const NNG_OPT_PEER_GID: &[u8] = b\"ipc:peer-gid\\0\";
pub const NNG_OPT_PEER_PID: &[u8] = b\"ipc:peer-pid\\0\";
pub const NNG_OPT_PEER_ZONEID: &[u8] = b\"ipc:peer-zoneid\\0\";

pub const NNG_OPT_WS_HEADER: &[u8] = b\"ws:header:\\0\";
pub const NNG_OPT_WS_HEADER_NEXT: &[u8] = b\"ws:hdr-next\\0\";
pub const NNG_OPT_WS_HEADER_RESET: &[u8] = b\"ws:hdr-reset\\0\";
pub const NNG_OPT_WS_HEADER_KEY: &[u8] = b\"ws:hdr-key\\0\";
pub const NNG_OPT_WS_HEADER_VALUE: &[u8] = b\"ws:hdr-val\\0\";
pub const NNG_OPT_WS_REQUEST_URI: &[u8] = b\"ws:request-uri\\0\";
pub const NNG_OPT_WS_TREE: &[u8] = b\"ws:tree\\0\";
pub const NNG_OPT_WS_SENDMAXFRAME: &[u8] = b\"ws:txframe-max\\0\";
pub const NNG_OPT_WS_RECVMAXFRAME: &[u8] = b\"ws:rxframe-max\\0\";
pub const NNG_OPT_WS_PROTOCOL: &[u8] = b\"ws:protocol\\0\";
pub const NNG_OPT_WS_FOLLOW_REDIRECTS: &[u8] = b\"ws:follow-redirects\\0\";
pub const NNG_OPT_WS_SEND_TEXT: &[u8] = b\"ws:send-text\\0\";
pub const NNG_OPT_WS_RECV_TEXT: &[u8] = b\"ws:recv-text\\0\";

pub const NNG_OPT_SOCKET_FD: &[u8] = b\"socket:fd\\0\";
pub const NNG_OPT_LISTEN_FD: &[u8] = b\"listen-fd\\0\";

pub const NNG_OPT_PAIR1_POLY: &[u8] = b\"pair1:polyamorous\\0\";
pub const NNG_OPT_SUB_PREFNEW: &[u8] = b\"sub:prefnew\\0\";
pub const NNG_OPT_REQ_RESENDTIME: &[u8] = b\"req:resend-time\\0\";
pub const NNG_OPT_REQ_RESENDTICK: &[u8] = b\"req:resend-tick\\0\";
pub const NNG_OPT_SURVEYOR_SURVEYTIME: &[u8] = b\"surveyor:survey-time\\0\";

pub const NNG_FLAG_NONBLOCK: core::ffi::c_int = 2;
";

    let out = PathBuf::new().join("src").join("lib.rs");

    let mut builder = bindgen::Builder::default();
    let paths = [
        //main header
        "nng.h",
        //HTTP API (separate header in NNG 2.x)
        "http.h",
    ];

    for path in paths {
        builder = builder.header(format!("{INCLUDE_PATH}/nng/{path}"));
    }

    let bindings = builder
        .raw_line(PREPEND_LIB)
        .ctypes_prefix("core::ffi")
        .use_core()
        .generate_comments(false)
        .layout_tests(false)
        .size_t_is_usize(true)
        .sort_semantically(true)
        .merge_extern_blocks(true)
        .derive_copy(true)
        .default_enum_style(bindgen::EnumVariation::ModuleConsts)
        .allowlist_type("nng.+")
        .allowlist_function("nng.+")
        .clang_arg(format!("-I{INCLUDE_PATH}"))
        .parse_callbacks(Box::new(ParseCallbacks))
        .generate()
        .expect("Unable to generate bindings");

    bindings
        .write_to_file(out)
        .expect("Couldn't write bindings!");
}

#[cfg(not(feature = "build-bindgen"))]
fn generate_lib() {}

fn get_android_vars() -> Option<(PathBuf, &'static str)> {
    if let Ok(android_ndk) = env::var("ANDROID_NDK_HOME") {
        let mut toolchain_file = PathBuf::new();
        toolchain_file.push(android_ndk);
        toolchain_file.push("build");
        toolchain_file.push("cmake");
        toolchain_file.push("android.toolchain.cmake");

        let target = env::var("TARGET").unwrap();
        let abi = match target.as_str() {
            "armv7-linux-androideabi" => "armeabi-v7a",
            "aarch64-linux-android" => "arm64-v8a",
            "i686-linux-android" => "x86",
            "x86_64-linux-android" => "x86_64",
            _ => return None,
        };

        Some((toolchain_file, abi))
    } else {
        None
    }
}

fn set_cmake_define_if_present(config: &mut cmake::Config, name: &str) {
    if let Ok(value) = env::var(name) {
        config.define(name, value);
    } else if let Ok(value) = env::var(format!("CARGO_NDK_{}", name)) {
        config.define(name, value);
    } else {
        println!("cargo:warning=Unable to find Android env variable '{}'. Hope for good default...", name);
    }
}

#[cfg(feature = "tls")]
fn build_mbedtls(nng: &mut cmake::Config, is_ninja: bool) {
    const MBEDTLS: &str = "mbedtls-3.6.7";
    let mut config = cmake::Config::new(MBEDTLS);

    if let Some((toolchain_file, abi)) = get_android_vars() {
        config.define("CMAKE_TOOLCHAIN_FILE", toolchain_file);
        config.define("ANDROID_ABI", abi);

        set_cmake_define_if_present(&mut config, "ANDROID_PLATFORM");
        set_cmake_define_if_present(&mut config, "ANDROID_STL");
        set_cmake_define_if_present(&mut config, "ANDROID_ARM_MODE");
        set_cmake_define_if_present(&mut config, "ANDROID_ARM_NEON");
    }

    if is_ninja {
        config.generator("Ninja");
    }
    config.define("ENABLE_PROGRAMS", "OFF");
    config.define("ENABLE_TESTING", "OFF");

    let dest = config.build();

    // Point nng's `find_package(MbedTLS)` at our vendored build.
    // `MbedTLS_DIR` is honored in config mode, which nng prefers; the
    // module-mode `MBEDTLS_ROOT_DIR` hint is kept as a fallback.
    nng.define("MbedTLS_DIR", dest.join("lib/cmake/MbedTLS").display().to_string());
    nng.define("MBEDTLS_ROOT_DIR", &dest);

    println!("cargo:rustc-link-search=native={}", dest.as_path().join("lib").display());
    // On some 64bit Linux distributions the library directory is `lib64` instead of `lib`
    #[cfg(target_os = "linux")]
    println!("cargo:rustc-link-search=native={}", dest.as_path().join("lib64").display());
}

/// Configures nng's OpenSSL TLS engine against the system OpenSSL that
/// `pkg-config` discovers, and emits the link directives Rust needs.
#[cfg(all(feature = "tls", feature = "tls-openssl"))]
fn build_openssl(nng: &mut cmake::Config) {
    let lib = pkg_config::probe_library("openssl").unwrap_or_else(|e| {
        panic!(
            "Unable to locate OpenSSL via pkg-config (`tls-openssl` requires \
             OpenSSL 3.5 or newer): {}",
            e
        );
    });

    // Point CMake's `find_package(OpenSSL 3.5 REQUIRED)` at the same
    // installation that pkg-config found, in case it is not in a default path.
    if let Some(include) = lib.include_paths.first() {
        nng.define("OPENSSL_INCLUDE_DIR", include.display().to_string());
        // Derive the installation prefix from e.g. `<prefix>/include`.
        if include.ends_with("include") {
            if let Some(root) = include.parent() {
                nng.define("OPENSSL_ROOT_DIR", root.display().to_string());
            }
        }
    }

    for path in &lib.link_paths {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    for libname in &lib.libs {
        // pkg-config reports either plain names (`-lssl`) or explicit
        // archive paths (`:libssl.a`).
        let prefix = if libname.starts_with(':') { "static" } else { "dylib" };
        println!("cargo:rustc-link-lib={prefix}={libname}");
    }
}

#[cfg(all(feature = "tls", not(feature = "tls-openssl")))]
fn build_openssl(_nng: &mut cmake::Config) {}

fn build() {
    let abs_include =
        std::fs::canonicalize(INCLUDE_PATH).expect("To get absolute path to include");
    let is_ninja = Command::new("ninja")
        .arg("--version")
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    println!("cargo:include={}", abs_include.display());

    let mut config = cmake::Config::new("nng");

    if let Some((toolchain_file, abi)) = get_android_vars() {
        config.define("CMAKE_TOOLCHAIN_FILE", toolchain_file);
        config.define("ANDROID_ABI", abi);

        set_cmake_define_if_present(&mut config, "ANDROID_PLATFORM");
        set_cmake_define_if_present(&mut config, "ANDROID_STL");
        set_cmake_define_if_present(&mut config, "ANDROID_ARM_MODE");
        set_cmake_define_if_present(&mut config, "ANDROID_ARM_NEON");
    }

    //Use ninja if present on system
    if is_ninja {
        config.generator("Ninja");
    }

    // Only a static nng is linked into this crate.
    config.define("BUILD_SHARED_LIBS", "OFF");
    config.define("NNG_TESTS", "OFF");
    // Since nng 2.x the compatibility (nanomsg legacy) API has been removed.
    // File descriptor transports are experimental, so don't use them.
    config.define("NNG_TRANSPORT_FDC", "OFF");
    config.define("NNG_ENABLE_COVERAGE", "OFF");
    // Do not build the nng command line tools.
    config.define("NNG_TOOLS", "OFF");
    config.define("NNG_ENABLE_NNGCAT", "OFF");

    #[cfg(not(feature = "stats"))]
    config.define("NNG_ENABLE_STATS", "OFF");
    #[cfg(feature = "stats")]
    config.define("NNG_ENABLE_STATS", "ON");

    #[cfg(not(feature = "http"))]
    config.define("NNG_ENABLE_HTTP", "OFF");
    #[cfg(feature = "http")]
    config.define("NNG_ENABLE_HTTP", "ON");

    #[cfg(not(feature = "websocket"))]
    {
        config.define("NNG_TRANSPORT_WS", "OFF");
        config.define("NNG_TRANSPORT_WSS", "OFF");
    }

    #[cfg(feature = "websocket")]
    {
        config.define("NNG_TRANSPORT_WS", "ON");
        #[cfg(feature = "tls")]
        config.define("NNG_TRANSPORT_WSS", "ON");
    }

    #[cfg(not(feature = "tls"))]
    {
        config.define("NNG_TRANSPORT_TLS", "OFF");
        config.define("NNG_ENABLE_TLS", "OFF");
    }
    #[cfg(feature = "tls")]
    {
        // Select the TLS backend nng should use. `tls-openssl` picks the
        // OpenSSL 3.5+ engine; everything else uses mbed TLS.
        let engine = if cfg!(feature = "tls-openssl") {
            "openssl"
        } else {
            "mbed"
        };
        config.define("NNG_TLS_ENGINE", engine);

        match engine {
            "openssl" => build_openssl(&mut config),
            _ => {
                let lib_prefix = if cfg!(feature = "tls-no-vendored") {
                    #[cfg(all(unix, feature = "tls-pkg-config"))] {
                        let result = pkg_config::probe_library("mbedtls").unwrap();
                        for link_path in result.link_paths {
                            println!("cargo:rustc-link-search=native={}", link_path.display());
                        }
                    }
                    "dylib"
                } else {
                    build_mbedtls(&mut config, is_ninja);
                    "static"
                };

                #[cfg(windows)]
                println!("cargo:rustc-link-lib=dylib=Bcrypt");
                println!("cargo:rustc-link-lib={lib_prefix}=mbedcrypto");
                println!("cargo:rustc-link-lib={lib_prefix}=mbedtls");
                println!("cargo:rustc-link-lib={lib_prefix}=mbedx509");
            },
        }

        config.define("NNG_TRANSPORT_TLS", "ON");
        config.define("NNG_ENABLE_TLS", "ON");
    }

    println!("cargo:rustc-link-lib=static=nng");
    let dest = config.build();

    #[cfg(windows)]
    println!("cargo:rustc-link-lib=dylib=Advapi32");
    println!("cargo:rustc-link-search=native={}", dest.as_path().join("lib").display());
    // On some 64bit Linux distributions the library directory is `lib64` instead of `lib`
    #[cfg(target_os = "linux")]
    println!("cargo:rustc-link-search=native={}", dest.as_path().join("lib64").display());
}

fn main() {
    generate_lib();
    build();
}
