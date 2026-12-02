use core::ffi::CStr;
use core::ptr;

use nng_c_sys::nng_http_client_alloc;
use nng_c_sys::nng_http_client_free;
use nng_c_sys::nng_init;
use nng_c_sys::nng_tls_engine_name;
use nng_c_sys::nng_url_free;
use nng_c_sys::nng_url_parse;
use nng_c_sys::nng_err::NNG_ENOTSUP;

#[test]
fn should_verify_tls_feature_enabled() {
    // NNG 2.x requires an explicit nng_init() call before the library is used.
    let result = unsafe { nng_init(ptr::null()) };
    assert_eq!(result, 0);

    let result = unsafe {
        CStr::from_ptr(nng_tls_engine_name())
            .to_str()
            .expect("unicode")
    };
    #[cfg(not(feature = "tls"))]
    assert_eq!(result, "none");
    #[cfg(feature = "tls-openssl")]
    assert_eq!(result, "OpenSSL");
    #[cfg(all(feature = "tls", not(feature = "tls-openssl")))]
    assert_eq!(result, "mbed");
}

#[test]
fn should_verify_http_feature_enabled() {
    let mut client = ptr::null_mut();
    #[cfg(not(feature = "http"))]
    {
        // When HTTP support is disabled the stub simply rejects the call;
        // building an URL first would still require a working library, so
        // initialize first as any real application would.
        let init = unsafe { nng_init(ptr::null()) };
        assert_eq!(init, 0);
        let result = unsafe { nng_http_client_alloc(&mut client, ptr::null()) };
        assert_eq!(result, NNG_ENOTSUP);
    }
    #[cfg(feature = "http")]
    {
        let init = unsafe { nng_init(ptr::null()) };
        assert_eq!(init, 0);
        let mut url = ptr::null_mut();
        let url_cstr: &[u8] = b"http://localhost/\0";
        let result = unsafe {
            nng_url_parse(&mut url, url_cstr.as_ptr() as *const core::ffi::c_char)
        };
        assert_eq!(result, 0);
        let result = unsafe { nng_http_client_alloc(&mut client, url) };
        assert_eq!(result, 0);
        unsafe {
            nng_http_client_free(client);
            nng_url_free(url);
        }
    }
}
