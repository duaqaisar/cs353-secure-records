# Lab checklist: what the group must run and record on its own VM

The Python code cannot produce these items. Each one needs a real run on your isolated
Ubuntu VM (or host-only network), with the output saved into `data/evidence/` or a
new evidence folder. Do not invent outputs. Replace every `PLACEHOLDER` evidence file.

| Lab | What to do on the VM | Evidence to save |
|---|---|---|
| 01 Assets and CIA | Fill `data/*/assets.csv` with your three assets and owners. Note OS and tools. | Written asset table |
| 02 Users and permissions | Create `admin`, `staff`, `student` users. Show an allowed and a denied file access with `ls -l` and `sudo -u` tests. | Terminal output |
| 03 Passwords and hashes | Run `portal.records_app` demo. Store test hashes. Run `sha256sum` on the evidence folder and save the manifest. | Hash manifest, terminal output |
| 04 Symmetric crypto | Run `portal.crypto_tools.encrypt_backup`, then `restore_backup`, and compare with `cmp`. | Backup round-trip output |
| 05 Asymmetric crypto | Generate an Ed25519 key pair with `generate_signing_keypair`. Sign `evidence_manifest.csv`. Edit a copy and show verification fails. Keep the private key out of the repo. | Signature check output |
| 06 Network | Run `ip addr`, `ss -tulpn`. Explain each listening port. | `ss` output |
| 07 Wireshark | Capture your own ICMP, DNS and HTTP traffic on the host-only network. Note source, destination, protocol and ports. Do not capture third-party traffic. | Capture file or screenshot of your own traffic |
| 08 UFW | Set `ufw default deny incoming`, allow the portal port you need, and deny 8000. Test from a separate isolated client. | `ufw status verbose` and client test output |
| 09 Vulnerability assessment | Inspect only your own services. Record one exposure, the rating, the fix, and a retest. | Before and after output |
| 10 SQL injection | Run `search` with `' OR '1'='1' --` in the portal. Show it returns nothing. | Terminal output |
| 11 XSS | Save a name containing harmless markup, then render it. Show it displays as text. | Rendered output |
| 12 Logs and incident | Run `python -m portal.records_app export-audit`, then the engine on that CSV. Write the timeline by hand and compare. | `out/` folder from the engine |

## Before submitting

1. Replace `data/evidence/*.txt` placeholders with the real evidence from the list above.
2. Regenerate the baseline with `build_manifest()` in `engine/manifest.py` (see the README
   for a copy-paste command), then sign the manifest with your own key stored outside the repo.
3. Run `python -m unittest -v` and save the output as a test-result file.
4. Write the report. Explain each rule threshold, each false positive, and at least one
   trade-off (security versus usability or cost).
5. Each member must be able to explain every part in the viva.
