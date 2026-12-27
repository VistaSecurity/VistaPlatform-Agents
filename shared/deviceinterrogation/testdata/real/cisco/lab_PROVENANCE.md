# Provenance: network device lab captures

The files in `lab_asa_9_20/`, `lab_iosxe_17_15/` and
`../paloalto/lab_panos_11_1/` are output captured on 2026-12-27 from our own
devices: the AWS lab in `infrastructure/network-device-lab`, which ran the
vendors' Marketplace images (ASAv 9.20(4)50, Catalyst 8000V IOS-XE 17.15.07,
VM-Series PAN-OS 11.1.6-h41). The devices were destroyed after the test.

- File names are `<device>__<command or xpath>`.
- Only carriage returns, prompts and the SSH client's closing line were removed.
- Names and addresses are the lab's own, from the configs in that directory:
  private ranges, `lab.example`, and documentation prefixes. The MAC addresses
  are AWS's. No file carries a key, a password hash or a pre-shared key.
