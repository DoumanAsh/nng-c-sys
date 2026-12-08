use core::ffi::CStr;
use core::ptr;

use nng_c_sys::{nng_url_parse, nng_url_free};
use nng_c_sys::{nng_http_client_alloc};
use nng_c_sys::{nng_init, nng_tls_engine_name};

#[test]
fn should_verify_tls_feature_enabled() {
    let result = unsafe {
        CStr::from_ptr(nng_tls_engine_name())
            .to_str()
            .expect("unicode")
    };
    #[cfg(not(feature = "tls"))]
    assert_eq!(result, "none");
    #[cfg(feature = "tls")]
    assert_ne!(result, "none");
}

#[test]
fn should_verify_http_feature_enabled() {
    unsafe {
        nng_init(ptr::null());
    }

    let mut url = ptr::null_mut();
    unsafe {
        nng_url_parse(&mut url, "http://example.com\0".as_ptr() as _);
    }
    let mut client = ptr::null_mut();
    let result = unsafe {
        nng_http_client_alloc(&mut client, url)
    };

    #[cfg(not(feature = "http"))]
    assert_eq!(result, nng_c_sys::nng_err::NNG_ENOTSUP);
    #[cfg(feature = "http")]
    {
        assert_eq!(result, 0);
        unsafe {
            nng_c_sys::nng_http_client_free(client);
        }
    }

    unsafe {
        nng_url_free(url);
    }
}
