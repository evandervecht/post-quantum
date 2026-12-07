# Target surface — what to inventory (defensive)

Where quantum-vulnerable cryptography hides. A network + certificate + source scan finds perhaps a
third; the rest comes from asset databases, vendor attestations and manual survey. (The active
discovery tooling itself is intentionally not in this review pack.)

## Software & protocol (beyond TLS)

- Protocols: IPsec/VPN, WireGuard, QUIC, SSH, Kerberos, DNSSEC, S/MIME, PGP.
- Identity & auth: SAML/OIDC/SSO signing, JWT signing, FIDO2/WebAuthn, OAuth token signing.
- Data at rest: the RSA/ECC key that wraps the AES data keys (the AES is fine; the wrapping is not).
- Supply-chain signing: package/GPG, container images (Sigstore), update frameworks, document and timestamp signing.
- Backups and long-retention archives — a harvest-now bullseye.

## Hardware (hardest — often fuse-bound, recall-not-repair)

- HSMs; TPMs (endorsement/attestation keys); secure elements / smartcards (PIV/CAC, SIM/eSIM, EMV, e-passports); secure-boot roots in one-time fuses (CPUs, BMCs, phones); hardware tokens; embedded/OT fleets (automotive ECUs, medical implants, meters, SCADA, satellites); network & offload hardware (routers, firewalls, LBs, TLS-offload NICs).
- Hardware roots of trust = Tier 0, lowest agility, widest blast; often the one asset that cannot be migrated in the field.

## Cloud & VPS (provider-controlled)

- Managed KMS / Key Vault, managed TLS / load balancers / CDN, cloud HSM, confidential-computing attestation, managed databases and object storage, cloud signing and workload identity.
- On cloud/VPS "hardware-rooted?" becomes "provider-controlled?" — a Tier-0 dependency you cannot patch. Levers: BYOK/HYOK, client-side encryption, provider hybrid-PQC where offered, and the ability to migrate off.

## OT: meeting-room & building devices

A frequently-missed class: meeting-room AV (displays, VC codecs, wireless presentation), VoIP/SIP
phones, cameras, room-booking panels, badge readers, printers/MFPs, and building systems
(BMS/HVAC). They are OT/IoT endpoints that light up several risks at once — shadow crypto (usually
owned by facilities, not security, so rarely inventoried), hardware-rooted firmware on long refresh
cycles, and provider-controlled cloud management. Their crypto: TLS and SIP-over-TLS to the
platform, DTLS-SRTP (ECDH) keying voice/video media, WPA2/WPA3 on Wi-Fi, and device firmware
signing. Tier them by what the room handles — a boardroom codec carrying confidential discussions
is a genuine harvest-now target (long secrecy lifetime), a lobby signage screen is not. The real
fix is governance: decide whether facilities or security owns them in the register, because the
usual answer is nobody.
