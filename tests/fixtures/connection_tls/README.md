These certificates and private key are public, test-only fixtures for a
loopback TLS server. They do not secure a real service and their CA private
key was discarded. Tests trust `ca.pem` only in a temporary SSL context; they
do not import it into the operating-system trust store.
server-self-signed.pem is a self-signed fixture using the same public test key,
valid from 2020 to 2040 and used only by the loopback server.
