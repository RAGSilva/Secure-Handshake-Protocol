# Create a keypar RSA 2048 bits and store the pair in a keystore 
keytool -genkey -alias hj -keyalg RSA -keystore hj.jks -keysize 2048 -storepass hjhjhjhj

# How to generate a public key certificate from the keystore above
#with th crtfcate stored in a file 
keytool -export -alias hj -keystore hj.jks -file hj.cer

# How to generate a public key certificate from the keystore above,
# exporting the certificate to  file, but in format BASE64
keytool -exportcert -alias hj -keystore hj.jks -file hjbase64.cer -rfc

# How to see the certificate stored in a file
keytool -printcert -file hj.cer

# How to import a certificate to a (trusted) keystore ?
keytool -import -file hj.cer -alias hj keystore trustedstore

# How to see the content of the keystore trustedstore ?
keytool -list -v -keystore trustedstore 

# How can I see the public key crtificates, stored in the trusted keystore
# that wil be conidered trustd in my current java installation ?
# This depends on the hierarchy (file system) where your installation is
keytool -list -v -keystore /Library/Java/Home/lib/security/cacerts 

