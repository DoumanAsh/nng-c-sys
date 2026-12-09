use std::{fs, env};
use std::io::{self, BufRead};
use std::path::{self, PathBuf};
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

pub const NNG_FLAG_ALLOC: core::ffi::c_int = 1;
pub const NNG_FLAG_NONBLOCK: core::ffi::c_int = 2;
";

    let out = PathBuf::new().join("src").join("lib.rs");

    let mut builder = bindgen::Builder::default();
    let paths = [
        //main header
        "nng.h",
        //main header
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

fn get_android_vars(target: &str) -> Option<(PathBuf, &'static str)> {
    if let Ok(android_ndk) = env::var("ANDROID_NDK_HOME") {
        let mut toolchain_file = PathBuf::new();
        toolchain_file.push(android_ndk);
        toolchain_file.push("build");
        toolchain_file.push("cmake");
        toolchain_file.push("android.toolchain.cmake");

        let abi = match target {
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
fn find_available_tls_engine() -> Option<&'static str> {
    if env::var("OPENSSL_ROOT_DIR").is_ok() || cfg!(feature = "tls-openssl") {
        Some("openssl")
    } else if env::var("MBEDTLS_ROOT").is_ok() || cfg!(feature = "tls-mbedtls") {
        Some("mbed")
    } else {
        None
    }
}

fn extract_lib_info(target: &str, lib: &path::Path) -> bool {
    let file_name = match lib.file_name().and_then(|name| name.to_str()) {
        Some(file_name) => file_name,
        None => {
            println!("cargo:warning=Library '{}' is not file", lib.display());
            return false;
        }
    };
    let (mut lib_name, extension) = match file_name.split_once('.') {
        Some((lib_name, extension)) => {
            (lib_name, extension.split_once('.').map(|(ext, _)| ext).unwrap_or(extension))
        },
        None => {
            println!("cargo:warning=Library '{}' is missing extension", lib.display());
            return false;
        }
    };
    let lib_kind = match extension {
        "a" | "lib" => Some("static"),
        "so" | "dll" | "dylib" | "bundle" => Some("dylib"),
        _ => {
            println!("cargo:warning=Unknown library '{file_name}' extension {extension}");
            None
        }
    };

    if let (Some(lib_kind), Some(lib_dir)) = (lib_kind, lib.parent()) {
        if !target.contains("windows-msvc") {
            if let Some(trimmed) = lib_name.strip_prefix("lib") {
                lib_name = trimmed;
            }
        }
        println!("cargo:rustc-link-lib={lib_kind}={lib_name}");
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        true
    } else {
        false
    }
}

fn build() {
    let target = env::var("TARGET").unwrap();
    let abs_include =
        std::fs::canonicalize(INCLUDE_PATH).expect("To get absolute path to nng include");
    let is_ninja = Command::new("ninja")
        .arg("--version")
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    println!("cargo:include={}", abs_include.display());

    let mut config = cmake::Config::new("nng");

    if let Some((toolchain_file, abi)) = get_android_vars(&target) {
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

    //Static linking only
    config.define("BUILD_SHARED_LIBS", "OFF");
    //Do not build the nng command line tools.
    config.define("NNG_TOOLS", "OFF");
    config.define("NNG_ENABLE_NNGCAT", "OFF");

    config.define("NNG_TESTS", "OFF");
    //BSD sockets are too much of niche
    config.define("NNG_TRANSPORT_FDC", "OFF");
    config.define("NNG_ENABLE_COVERAGE", "OFF");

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
        config.define("NNG_TRANSPORT_TLS", "ON");
        config.define("NNG_ENABLE_TLS", "ON");
        if let Some(engine) = find_available_tls_engine() {
            config.define("NNG_TLS_ENGINE", engine);
        }
    }

    let dest = config.build();
    let cmake_cache = dest.join("build").join("CMakeCache.txt");
    let mut link_mbed = false;
    match fs::File::open(&cmake_cache) {
        Ok(cache) => {
            let cache = io::BufReader::new(cache);
            for line in cache.lines() {
                match line {
                    Ok(line) => if let Some((key, value)) = line.split_once('=') {
                        match key {
                            "OPENSSL_CRYPTO_LIBRARY:FILEPATH" | "OPENSSL_SSL_LIBRARY:FILEPATH" => {
                                let lib = path::Path::new(value);
                                extract_lib_info(&target, lib);
                            },
                            "MBEDCRYPTO_LIBRARY:FILEPATH" | "MBEDTLS_LIBRARY:FILEPATH" | "MBEDX509_LIBRARY:FILEPATH" => {
                                let lib = path::Path::new(value);
                                if extract_lib_info(&target, lib) {
                                    link_mbed = true;
                                }
                            },
                            _ => continue
                        }
                    },
                    Err(error) => {
                        println!("cargo:warning=CMakeCache.txt IO error: {error}");
                    }
                }
            }
        },
        Err(error) => {
            println!("cargo:warning=Unable to read CMakeCache.txt: {error}");
        }
    }

    if link_mbed {
        #[cfg(windows)]
        println!("cargo:rustc-link-lib=dylib=Bcrypt");
    }
    #[cfg(windows)]
    println!("cargo:rustc-link-lib=dylib=Advapi32");

    println!("cargo:rustc-link-lib=static=nng");
    println!("cargo:rustc-link-search=native={}", dest.as_path().join("lib").display());
    // On some 64bit Linux distributions the library directory is `lib64` instead of `lib`
    #[cfg(target_os = "linux")]
    println!("cargo:rustc-link-search=native={}", dest.as_path().join("lib64").display());
}

fn main() {
    generate_lib();
    build();
}
