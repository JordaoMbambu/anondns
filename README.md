# anondns

AD Integrated DNS enumeration via anonymous LDAP bind — dumps records that `adidnsdump` misses without credentials.

## Why?

Tools like `adidnsdump` and `bloodyAD` are built for **authenticated** users. When you only have an anonymous bind, they miss records — including juicy ones like `devops-portal` or internal app vhosts.

`anondns` uses a true anonymous simple bind and decodes `dnsRecord` blobs according to the [MS-DNSP spec](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dnsp/f97756c9-3783-428b-9451-b376f877571a), correlating each hostname with its resolved data in a single pass.

## Install

```bash
git clone https://github.com/Lawliet06/anondns.git
cd anondns
pip install ldap3
```

## Usage

```bash
# Basic dump
python3 anondns.py <DC_IP> <domain>

# List zones only
python3 anondns.py <DC_IP> <domain> --zones-only

# Specific zone + CSV export
python3 anondns.py <DC_IP> <domain> --zone <zone> -o records.csv

# ForestDnsZones
python3 anondns.py <DC_IP> <domain> --forest

# Legacy (System partition)
python3 anondns.py <DC_IP> <domain> --legacy
```

## Examples

### Zone discovery

```bash
python3 anondns.py 10.129.7.10 darkness.htb --zones-only
```

![zones](screenshots/zones.png)

### Full DNS dump

```bash
python3 anondns.py 10.129.7.10 darkness.htb
```

![dump](screenshots/dump.png)

### CSV export

```bash
python3 anondns.py 10.129.7.10 darkness.htb -o records.csv
```

![csv](screenshots/csv.png)

## adidnsdump vs anondns

| | adidnsdump | anondns |
|---|---|---|
| Auth required | Yes (NTLM/Kerberos) | No (anonymous bind) |
| Bind type | NTLM | Simple anonymous |
| Hidden records | Shows `?`, resolves via DNS | Decodes binary blobs directly from LDAP |
| Records found (anon) | Partial | All accessible records |

## How it works

1. Anonymous simple bind to the DC via LDAP
2. Enumerates `dnsZone` objects under `CN=MicrosoftDNS,DC=DomainDnsZones,...`
3. Lists all child objects of each zone (`objectClass=*`, scope `LEVEL`)
4. Decodes `dnsRecord` binary attributes (MS-DNSP `DNS_RPC_RECORD`, 24-byte header, little-endian)
5. Correlates the LDAP `name` attribute with the decoded type and data

## Requirements

- Python 3.8+
- `ldap3`

## Disclaimer

For authorized security testing and educational purposes only. Only use on systems you have explicit permission to test.

## License

MIT
