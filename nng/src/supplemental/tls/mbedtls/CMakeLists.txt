#
# Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
#
# This software is supplied under the terms of the MIT License, a
# copy of which should be located in the distribution where this
# file was obtained (LICENSE.txt).  A copy of the license may also be
# found online at https://opensource.org/licenses/MIT.
#

# Helper to pull the real location out of an imported target
function(get_imported_location out_var target)
  get_target_property(loc ${target} IMPORTED_LOCATION)
  if(NOT loc OR loc STREQUAL "loc-NOTFOUND")
    get_target_property(loc ${target} IMPORTED_LOCATION_RELEASE)
  endif()
  if(NOT loc OR loc STREQUAL "loc-NOTFOUND")
    get_target_property(loc ${target} IMPORTED_LOCATION_RELWITHDEBINFO)
  endif()
  if(NOT loc OR loc STREQUAL "loc-NOTFOUND")
    get_target_property(loc ${target} IMPORTED_LOCATION_DEBUG)
  endif()
  if(NOT loc OR loc STREQUAL "loc-NOTFOUND")
    get_target_property(loc ${target} IMPORTED_LOCATION_MINSIZEREL)
  endif()
  set(${out_var} "${loc}" PARENT_SCOPE)
endfunction()

if (NNG_TLS_ENGINE STREQUAL "mbed")
    message(NOTICE "
        ************************************************************
        Linking against Mbed TLS may change license terms.
        Consult a lawyer and the license files for details.
        ************************************************************")
    nng_sources(mbedtls.c)
    nng_defines(NNG_SUPP_TLS)
    # For now Mbed TLS has PSK unconditionally
    nng_defines(NNG_SUPP_TLS_PSK)
    nng_defines(NNG_TLS_ENGINE_MBEDTLS)

    # Fallback to downloading on failing to find package
    set(MBEDTLS_FALLBACK_VERSION "4.3.0" CACHE STRING "Mbed TLS version to use as fallback")
    set(MBEDTLS_FALLBACK_SHA256 "1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18" CACHE STRING "SHA-256 of mbedtls-${MBEDTLS_FALLBACK_VERSION}.tar.bz2")

    # Make sure not to use nng's module as it sets some nasty variables
    find_package(MbedTLS QUIET CONFIG)
    if (NOT MbedTLS_FOUND)
        include(FetchContent)

        message(STATUS "System Mbed TLS not found – downloading ${MBEDTLS_FALLBACK_VERSION}")

        # Setup variables for mbedtls to keep it lean
        set(ENABLE_TESTING  OFF CACHE INTERNAL "")
        set(ENABLE_PROGRAMS OFF CACHE INTERNAL "")

        FetchContent_Declare(
            MbedTLS
            URL      https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_FALLBACK_VERSION}/mbedtls-${MBEDTLS_FALLBACK_VERSION}.tar.bz2
            URL_HASH SHA256=${MBEDTLS_FALLBACK_SHA256}
            EXCLUDE_FROM_ALL
            SYSTEM
        )

        FetchContent_MakeAvailable(MbedTLS)
        message(STATUS "Fallback MBEDTLS_ROOT=${mbedtls_SOURCE_DIR}")
    endif()

    # If Mbed TLS was added by a consuming project, then we should use that
    # instance of it, instead of configuring our own.
    if (TARGET mbedtls)
        # LINK_ONLY to avoid exprot
        target_link_libraries(nng PRIVATE
          $<LINK_ONLY:mbedtls>
          $<LINK_ONLY:$<IF:$<TARGET_EXISTS:tfpsacrypto>,tfpsacrypto,mbedcrypto>>
          $<LINK_ONLY:mbedx509>
        )

        set(MBEDTLS_LIBRARY "${mbedtls_BINARY_DIR}/library/libmbedtls.a" CACHE FILEPATH "Path to libmbedtls" FORCE)
        if (TARGET tfpsacrypto)
            set(MBEDCRYPTO_LIBRARY   "${mbedtls_BINARY_DIR}/library/libtfpsacrypto.a" CACHE FILEPATH "Path to libmbedcrypto" FORCE)
        else()
            set(MBEDCRYPTO_LIBRARY   "${mbedtls_BINARY_DIR}/library/libmbedcrypto.a" CACHE FILEPATH "Path to libmbedcrypto" FORCE)
        endif()
        set(MBEDX509_LIBRARY "${mbedtls_BINARY_DIR}/library/libmbedx509.a" CACHE FILEPATH "Path to libmbedx509" FORCE)

        # Due to LINK_ONLY we need to manually include all headers
        if (DEFINED mbedtls_SOURCE_DIR)
          target_include_directories(nng PRIVATE "${mbedtls_SOURCE_DIR}/include")
          if (EXISTS "${mbedtls_SOURCE_DIR}/tf-psa-crypto/include")
            target_include_directories(nng PRIVATE
              "${mbedtls_SOURCE_DIR}/tf-psa-crypto/include")
          endif()
          if (EXISTS "${mbedtls_SOURCE_DIR}/tf-psa-crypto/drivers/builtin/include")
            target_include_directories(nng PRIVATE
              "${mbedtls_SOURCE_DIR}/tf-psa-crypto/drivers/builtin/include")
          endif()
        endif()
    else()
        message(STATUS "Attempt to use system Mbed TLS")
        # We want to prefer config mode over our local find package.
        # mbedTLS v3 has a config file, which should work better than
        # what we do here.  We only make this override locally, to
        # avoid confounding any other package consumers, and we honor overrides.
        if (NOT (DEFINED CMAKE_FIND_PACKAGE_PREFER_CONFIG))
            set(CMAKE_FIND_PACKAGE_PREFER_CONFIG TRUE)
            nng_find_package(MbedTLS)
            unset(CMAKE_FIND_PACKAGE_PREFER_CONFIG)
        else()
            nng_find_package(MbedTLS)
        endif()

        get_imported_location(MBEDTLS_LIBRARY      MbedTLS::mbedtls)
        get_imported_location(MBEDX509_LIBRARY     MbedTLS::mbedx509)
        if (TARGET MbedTLS::tfpsacrypto)
            get_imported_location(MBEDCRYPTO_LIBRARY   MbedTLS::tfpsacrypto)
            nng_link_libraries_public(MbedTLS::mbedtls MbedTLS::tfpsacrypto MbedTLS::mbedx509)
        else()
            get_imported_location(MBEDCRYPTO_LIBRARY   MbedTLS::mbedcrypto)
            nng_link_libraries_public(MbedTLS::mbedtls MbedTLS::mbedcrypto MbedTLS::mbedx509)
        endif()

        set(MBEDTLS_LIBRARY      "${MBEDTLS_LIBRARY}"      CACHE FILEPATH "Path to libmbedtls" FORCE)
        set(MBEDX509_LIBRARY     "${MBEDX509_LIBRARY}"     CACHE FILEPATH "Path to libmbedx509" FORCE)
        set(MBEDCRYPTO_LIBRARY   "${MBEDCRYPTO_LIBRARY}"   CACHE FILEPATH "Path to libmbedcrypto" FORCE)
    endif()
endif()
