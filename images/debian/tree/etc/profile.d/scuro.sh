# shellcheck shell=sh
# Scuro: this machine has no network card. Programs reach the network through
# its agent's proxies; the machine's policy decides what is allowed. Keep these
# in step with SetEnv in /etc/ssh/sshd_config.d/scuro.conf.
export http_proxy=http://127.0.0.1:3128 https_proxy=http://127.0.0.1:3128
export HTTP_PROXY=$http_proxy HTTPS_PROXY=$https_proxy
export all_proxy=socks5h://127.0.0.1:1080 ALL_PROXY=socks5h://127.0.0.1:1080
export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
# The machine's CA certificates plus Scuro's inspection CA, when there is one.
if [ -r /run/scuro-ca/ca-bundle.pem ]; then
	export SSL_CERT_FILE=/run/scuro-ca/ca-bundle.pem
	export CURL_CA_BUNDLE=$SSL_CERT_FILE REQUESTS_CA_BUNDLE=$SSL_CERT_FILE GIT_SSL_CAINFO=$SSL_CERT_FILE
	export CARGO_HTTP_CAINFO=$SSL_CERT_FILE
fi
