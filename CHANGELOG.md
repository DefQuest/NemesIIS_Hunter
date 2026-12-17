# Change log

## 4.0

First public version.

- Links `.compiled` files to IIS requests, by request ID or by time.
- Finds what each attacker IP did in Windows event logs, with Hayabusa alerts if available.
- Follows files in `$MFT` and `$J`, and looks up their SHA1 in Sysmon and Amcache.
- Names MITRE ATT&CK techniques, with how sure each one is and its proof.
- Keeps several attackers apart, each with its own time window.
