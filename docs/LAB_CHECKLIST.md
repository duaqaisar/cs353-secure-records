# Lab checklist: what the group must run and record on its own VM

The Python code cannot produce these items. Each one needs a real run on the group's isolated Ubuntu
VM (or host-only network). Save each output into the evidence file listed in the last column, replacing
the file that is there. Do not invent outputs.

| Lab | What to do on the VM | Evidence to save | Saves to |
|---|---|---|---|
| 01 Assets and CIA | Check `data/*/assets.csv` against your three assets and owners. Record the OS and tool versions. | Written asset table, OS and tool versions | `EV-01.txt` |
| 02 Users and permissions | Create `admin`, `staff` and `student` users. Show an allowed and a denied file access with `ls -l` and `sudo -u` tests. | Terminal output | `EV-02.txt` |
| 03 Passwords and hashes | Run the `portal.records_app` demo. Record the test hashes. Run `sha256sum` on the evidence folder. | Hash output, terminal output | `EV-03.txt` |
| 04 Symmetric crypto | Run `portal.crypto_tools.encrypt_backup`, then `restore_backup`, and compare with `cmp`. | Backup round-trip output | `EV-04.txt` |
| 05 Asymmetric crypto | Generate an Ed25519 key pair with `generate_signing_keypair`. Sign `evidence_manifest.csv`. Change a copy and show that verification fails. Keep the private key outside the repo. | Signature check output | `EV-05.txt` |
| 06 Network | Run `ip addr` and `ss -tulpn`. Explain each listening port. | `ip` and `ss` output | Lab 06 is cited with `EV-06`. Save it as `evidence/lab06.txt` in your local notes. |
| 07 Wireshark | Capture your own ICMP, DNS and HTTP traffic on the host-only network. Note the source, destination, protocol and ports. Do not capture third-party traffic. | Capture summary of your own traffic | `EV-07.txt` |
| 08 UFW | Set `ufw default deny incoming` and allow only the port your test service uses (8081 in this project). Confirm that other ports, such as 8080, are refused. Test from a separate isolated client if you can. | `ufw status verbose` and client test output | `EV-08.txt` |
| 09 Vulnerability assessment | Scan only your own services. Record one exposure, its rating, the fix, and a retest. | Before and after output | `EV-06.txt` (before) and `EV-11.txt` (after) |
| 10 SQL injection | Run `search` with `' OR '1'='1' --` in the portal. Show that it returns no rows. | Terminal output | `EV-09.txt` |
| 11 XSS | Save a name containing harmless markup, then render it. Show that it displays as text. | Rendered output | `EV-10.txt` |
| 12 Logs and incident | Run `python -m portal.records_app export-audit`, then the engine on that CSV. Write the timeline by hand and compare. | Audit export and engine output | `EV-12.txt` |

## Before submitting

1. Check that each file in `data/normal/evidence/` holds the real output from its lab, as listed above.
   Check that the files in `data/altered/evidence/` match the normal set, except for the deliberate
   change to `EV-06`.
2. If you changed any evidence file, rebuild the baseline manifest. Run this from the repository root:

   ```bash
   python3 -c "from pathlib import Path; from engine.manifest import build_manifest; d=Path('data/normal'); build_manifest(d/'evidence', sorted((d/'evidence').glob('*.txt')), d/'evidence_manifest.csv')"
   ```

   Then sign the new manifest with your own key pair, kept outside the repo. Changing the normal
   evidence also means the altered dataset must be rebuilt, and its manifest must stay the original
   baseline, so that the change to `EV-06` is still detected.
3. Run the tests and save the output:

   ```bash
   python3 -m unittest discover -s tests -t . 2>&1 | tee evidence/tests_output.txt
   ```

4. Write the report. Explain each rule threshold, each likely false positive, and at least one
   trade-off between security and usability or cost.
5. Each member must be able to explain every part of the project in the viva.
