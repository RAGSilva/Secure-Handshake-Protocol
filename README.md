# Secure Handshake Protocol (SHP)

## Security Guarantees

- User Authentication
- Integrity 
  - Connection oriented message integrity (with no recovery, through HMACs and Digital Signatures)
  - Flow integrity (through nonces)
- Anti-message-replaying
- Confidentiality
