# Secure Handshake Protocol (SHP)
SRSC Assignment #2

## Packet Structure

<img height="300px" src="https://github.com/user-attachments/assets/d462729b-2b38-4ffd-a539-98ed8dc9a790"/>

---
## Security Guarantees

- User Authentication?
- Integrity 
  - Connection oriented message integrity (with no recovery, through HMACs and Digital Signatures)
  - Flow integrity (through nonces)
- Anti-message-replaying
- Confidentiality
