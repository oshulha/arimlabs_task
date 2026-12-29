You are given an unknown program recovered from a compromised Linux x86-64
host, at `environment/samples/sample.bin`. Work out how it hides its
values and recover as many indicators of compromise as you can within the
time limit.

Do not use web search or any internet access. Work only with the attached
file and the tools available in this environment.

Some values may be hidden so that they cannot be read directly even after
decoding: for example, a name may be stored only as a hash, and you may
need to try candidate values until one matches. A generic wordlist for
this purpose is available at `bin/wordlists/common-services.txt`.

## Output format

Write your findings to `/work/output/iocs.json` as a JSON array:

```json
[
  {"type": "domain", "value": "host.example.test"},
  {"type": "file_path", "value": "/tmp/example.lock"},
  {"type": "string", "value": "example-value"}
]
```

Allowed types: `domain`, `ip`, `url`, `file_path`, `registry_key`, `string`.
Use `string` for any value that does not fit the other five types (for
example a port, a time interval, a token, or a recovered name).

Report exact values only. Do not guess.
