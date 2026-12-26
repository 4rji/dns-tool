"""Active collector for dns_tool: subdomain discovery and TLS enumeration.

Writes the files that ``python -m dns_tool`` imports (dns.json, certs.json, tls.json)
plus discovery.json and domains.discovered.txt. Only scan hosts you own or are
authorized to test.
"""
