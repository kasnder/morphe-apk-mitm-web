minimal.apk is a small test package created for this project with Android
SDK AAPT2 35.0.1 and D8. Its manifest has package test.browser.noxml,
minSdk 24, and a string resource but no XML resource. Its DEX contains simple
X509TrustManager, HostnameVerifier, and OkHttp CertificatePinner test classes,
including the Kotlin-style check method. All seven recognized methods are
present with bodies long enough to patch.
It is an unsigned fixture and is not intended for installation.
