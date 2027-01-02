<p align="center">
    <img src="https://www.cerberauth.com/logos/vulnapi.png" height="150" alt="vulnapi logo">
</p>

---

[![Join Discord](https://img.shields.io/discord/1242773130137833493?label=Discord&style=for-the-badge)](https://www.cerberauth.com/community)
[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/cerberauth/vulnapi/ci.yml?branch=main&label=core%20build&style=for-the-badge)](https://github.com/cerberauth/vulnapi/actions/workflows/ci.yml)
![Latest version](https://img.shields.io/github/v/release/cerberauth/vulnapi?sort=semver&style=for-the-badge)
[![Github Repo Stars](https://img.shields.io/github/stars/cerberauth/vulnapi?style=for-the-badge)](https://github.com/cerberauth/vulnapi)
![License](https://img.shields.io/github/license/cerberauth/vulnapi?style=for-the-badge)

# VulnAPI: An API Security Vulnerability Scanner

VulnAPI is an Open-Source DAST designed to help you scan your APIs for common security vulnerabilities and weaknesses.

By using this tool, you can detect and mitigate security vulnerabilities in your APIs before they are exploited by attackers.

![Demo](demo.gif)

📖 Documentation: [www.cerberauth.com/docs/vulnapi/](https://www.cerberauth.com/docs/vulnapi/)

## Installation

Before making your first scan with VulnAPI, you have to download and install it. Please follow the instructions on the [Installation documentation](https://www.cerberauth.com/docs/vulnapi/installation/) page.

## Documentation

Before scanning, you can discover target API useful information by using the `discover` command.

The Vulnerability Scanner CLI offers two methods for scanning APIs:
* **Using Curl-like CLI**: This method involves directly invoking the CLI with parameters resembling curl commands.
* **Using OpenAPI Contracts**: This method utilizes OpenAPI contracts to specify API endpoints for scanning.

### Discover Command

To discover target API useful information, leaked files and well-known path execute the following command:

```bash
vulnapi discover api [API_URL]
```

Example output:

```bash
|     TYPE      |                     URL                     |
|---------------|---------------------------------------------|
| OpenAPI       | http://localhost:5000/openapi.json          |
| GraphQL       | http://localhost:5000/graphql               |
| Well-Known    | http://localhost:8080/.well-known/jwks.json |
| Exposed Files | http://localhost:8080/.env.dev              |

| TECHNOLOGIE/SERVICE |     VALUE     |
|---------------------|---------------|
| Framework           | Flask:2.2.3   |
| Language            | Python:3.7.17 |
| Server              | Flask:2.2.3   |
```

### Using Curl-like CLI

To perform a scan using the Curl-like CLI, execute the following command:

```bash
vulnapi scan curl [API_URL] [CURL_OPTIONS]
```

Replace `[API_URL]` with the URL of the API to scan, and `[CURL_OPTIONS]` with any additional curl options you wish to include.

### Using OpenAPI Contracts

To perform a scan using OpenAPI contracts, execute the following command:

```bash
echo "[JWT_TOKEN]" | vulnapi scan openapi [PATH_OR_URL_TO_OPENAPI_FILE] --token-stdin
```

Replace [PATH_OR_URL_TO_OPENAPI_FILE] with the path or the URL to the OpenAPI contract JSON file and [JWT_TOKEN] with the JWT token to use for authentication.
`--include-path`, `--exclude-path`, `--tag`, `--operation-id` and `--method` scan part of a large API, and `--dry-run` (on every scan and discover command) prints what would be tested without sending any request. 
`--server-index` selects one of the servers of the document, `--include-optional-params` also sends the optional parameters, `--seed` repeats the generated values of a previous run (shown with `--verbose`), `--strict-spec` fails on an invalid document and `--allow-external-refs` resolves `$ref` to other files.

Request bodies are generated as JSON, form URL encoded, multipart, XML or plain text, in that order of preference; `--prefer-media-type` picks another one an operation offers. Operations accepting none of them are skipped.

### Using a Configuration File

Describe the scan in a `vulnapi.yaml` file, then run `vulnapi scan`:

```yaml
version: 1
target:
  openapi: ./openapi.yaml
identities:
  default:
    schemes:
      "*": { env: JWT_TOKEN }
```

Secrets are only referenced from the file (`env`, `file`, `command` or `oauth2`). See the [configuration file reference](https://www.cerberauth.com/docs/vulnapi/reference/configuration-file/) for every setting.

## Output

The CLI provides detailed reports on any vulnerabilities detected during the scan. Below is an example of the output format:

| TECHNOLOGIE/SERVICE |     VALUE     |
|---------------------|---------------|
| Framework           | Flask:2.2.3   |
| Language            | Python:3.11.9 |
| Server              | Flask:2.2.3   |


Advice: There are some low-risk issues. It's advised to take a look.

|          OPERATION           | RISK LEVEL | CVSS 4.0 SCORE |             OWASP              |         VULNERABILITY          |
|------------------------------|------------|----------------|--------------------------------|--------------------------------|
| GET /                        | Medium     |            5.1 | API8:2023 Security             | X-Frame-Options Header is      |
|                              |            |                | Misconfiguration               | missing                        |
|                              | Medium     |            5.1 | API8:2023 Security             | CORS Headers are missing       |
|                              |            |                | Misconfiguration               |                                |
|                              | Medium     |            5.1 | API8:2023 Security             | CSP frame-ancestors policy is  |
|                              |            |                | Misconfiguration               | not set                        |
|                              | Info       |            0.0 | API8:2023 Security             | X-Content-Type-Options Header  |
|                              |            |                | Misconfiguration               | is missing                     |
|                              | Info       |            0.0 | API8:2023 Security             | Operation May Accepts          |
|                              |            |                | Misconfiguration               | Unauthenticated Requests       |
|                              | Info       |            0.0 | API8:2023 Security             | HSTS Header is missing         |
|                              |            |                | Misconfiguration               |                                |
|                              | Info       |            0.0 | API8:2023 Security             | CSP Header is not set          |
|                              |            |                | Misconfiguration               |                                |
| GET /books/v1                | Medium     |            5.1 | API8:2023 Security             | CSP frame-ancestors policy is  |
|                              |            |                | Misconfiguration               | not set                        |
|                              | Medium     |            5.1 | API8:2023 Security             | X-Frame-Options Header is      |
|                              |            |                | Misconfiguration               | missing                        |
|                              | Medium     |            5.1 | API8:2023 Security             | CORS Headers are missing       |
|                              |            |                | Misconfiguration               |                                |
|                              | Info       |            0.0 | API8:2023 Security             | CSP Header is not set          |
|                              |            |                | Misconfiguration               |                                |
|                              | Info       |            0.0 | API8:2023 Security             | HSTS Header is missing         |
|                              |            |                | Misconfiguration               |                                |
|                              | Info       |            0.0 | API8:2023 Security             | X-Content-Type-Options Header  |
|                              |            |                | Misconfiguration               | is missing                     |
|                              | Info       |            0.0 | API8:2023 Security             | Operation May Accepts          |
|                              |            |                | Misconfiguration               | Unauthenticated Requests 

In this example, each line represents a detected vulnerability, severity level (critical), vulnerability type, affected operation (GET http://localhost:8080/), and a description of the vulnerability.

## Exit Status

| Status | Meaning |
|--------|---------|
| `0` | No finding at or above the `--fail-on` level with at least the `--min-confidence` confidence |
| `1` | Findings at or above the `--fail-on` level (by default CVSS 1; any finding when checks are selected with `--scans` or `--only-scans-above-threshold`) |
| `2` | The scan could not run, or checks errored and `--fail-on-error` is set |

A finding resting on a comparison has its decisive request sent a second time, so a transient response is not reported; when it cannot be repeated, it is at most `firm`. Unsafe methods are only repeated with `--allow-unsafe-methods`. Findings carry the request and response proving them, and the one they were compared to, as evidence, with credentials masked.

`--min-severity` narrows what the terminal shows, without changing the exit status nor the report files.

## Confidence

Every finding says how sure the scanner is:

| Level | Meaning |
|-------|---------|
| `confirmed` | Observed and verified (against a baseline or a callback, with a cracked secret), or a plain fact of the response, such as a missing header |
| `firm` | Strong signal from one response, not verified |
| `tentative` | Heuristic, or a legitimate API could answer the same |

`--min-confidence` (or `report.minConfidence` in the configuration file) is `firm` by default: `tentative` findings are reported, but do not change the exit status and are left out of the terminal view, which says how many. Report files and `--report-url` always get every finding. When `--scans` selects the checks and `--min-confidence` is not set, any confidence fails. `vulnapi checks` lists the default confidence of each check.

## Scan Server

`vulnapi serve` runs scans requested over HTTP, for CI pipelines and other tools: submit a job, poll its status, then download its report in any report format. The API is described in [server/openapi.yaml](server/openapi.yaml).

```bash
export VULNAPI_SERVER_TOKEN=$(openssl rand -hex 32) API_TOKEN=...
vulnapi serve --allow-target api.example.com --credential staging=API_TOKEN

curl -H "Authorization: Bearer $VULNAPI_SERVER_TOKEN" -H "Content-Type: application/json" \
  -d '{"type": "curl", "target": "https://api.example.com/users", "credential": "staging"}' http://127.0.0.1:8080/scans
curl -H "Authorization: Bearer $VULNAPI_SERVER_TOKEN" http://127.0.0.1:8080/scans/<id>/report?format=sarif
```

Clients authenticate with this token, or with a JWT (`--jwt-issuer` and `--jwt-audience`); without authentication the server only listens on the loopback interface. Scans only send requests to the `--allow-target` hosts, within `--budget` requests at `--rate`, and jobs refer to credentials by name. Jobs are kept in memory for `--ttl`. The server does not serve TLS: put it behind a reverse proxy to expose it.

## Vulnerabilities Detected

All the vulnerabilities detected by the project are listed at this URL: [API Vulnerabilities Detected](https://www.cerberauth.com/docs/vulnapi/vulnerabilities?utm_source=github&utm_medium=readme).

They are also available offline with the `catalog` command: the checks and the findings they report, with severity, CVSS 4.0 vector, CWE, CAPEC, OWASP, implications and dependencies. On a terminal it opens an interactive browser (`tab` switches tabs, `/` filters, `1`-`9` follow links, `b` goes back).

```bash
vulnapi catalog
vulnapi catalog findings --cwe CWE-345
vulnapi catalog checks --severity critical --json
vulnapi catalog show jwt-alg-none
```

> More vulnerabilities and best practices will be added in future releases. If you have any suggestions or requests for additional vulnerabilities or best practices to be included, please feel free to open an issue or submit a pull request.

## Out-of-Band Checks

`jwt.jku_injection` and `jwt.x5u_injection` are confirmed when the target requests a URL placed in the token header. They are skipped unless a callback endpoint is configured:

- built-in listener, when the target can reach the scanner (same network, tunnel or CI service address): `--callback-listen 0.0.0.0:8089 --callback-url http://scanner.example:8089`
- your own collector: `--callback-url https://collector.example --callback-poll-url https://collector.example/hits`

With your own collector, `<callback-url>/<id>` must record every request whose path starts with `/<id>`, and `GET <poll-url>?id=<id>` must answer a JSON array of `{"time", "remote_addr", "method", "path"}`, empty when nothing was received.

`--callback-wait` sets how long to wait for the request (5s by default). The listener is reachable by anyone who can reach its address while the scan runs. Only use these checks on systems you are authorised to test.

## Authorization Checks

`broken_authorization.object_replay` (BOLA) and `broken_authorization.function_replay` (BFLA) send the request of one identity again with the credentials of another one, and report when the answer is the same. They are skipped with a single identity.

```bash
vulnapi scan openapi ./openapi.json --security-schemes bearerAuth="$TOKEN_A" --auth-b bearerAuth="$TOKEN_B" --object-id id=42
```

`--object-id name=value` names an object the first identity owns. Identities can also be declared in `vulnapi.yaml`; the `default` one is scanned and the others replay its requests:

```yaml
version: 1
identities:
  default:
    role: admin
    schemes:
      bearerAuth: { env: TOKEN_ADMIN }
  member:
    role: user
    schemes:
      bearerAuth: { env: TOKEN_USER }
```

Make the most privileged identity the `default` one: `function_replay` does not replay requests with an identity whose role is an administrator one (such as `admin` or `owner`) when the scanned identity has another role.

Findings have tentative confidence, since both identities may legitimately get the same answer, so they only fail the scan with `--min-confidence tentative` or when `--scans` selects the check. Only an object named with `--object-id` gives firm confidence, as the scanner then knows who owns it. Only `GET`, `HEAD` and `OPTIONS` requests are replayed unless `--allow-unsafe-methods` is set.

## Injection Checks

The `injection.*` checks send crafted values in the path, query, header, cookie and body parameters: open redirect, CRLF, SQL (error and boolean based), command, XXE, LDAP and XPath injection. They are **off by default**: only run them on systems you are authorised to test.

```bash
vulnapi scan curl "http://localhost:8080/users?name=alice" --allow-intrusive
```

`POST`, `PUT`, `PATCH` and `DELETE` operations also need `--allow-unsafe-methods`. Their requests are really executed, many times and with unexpected values, so they can create, change or delete data: only allow them on a disposable environment. Requests are capped by `--intrusive-budget` (2000) and `--intrusive-operation-budget` (200); a check cut short is counted as skipped.

## Proxy Support

The scanner supports proxy configurations for scanning APIs behind a proxy server. To use a proxy, set the `HTTP_PROXY` or `HTTPS_PROXY` environment variables with the proxy URL.

A command arg `--proxy` is also available to specify the proxy URL.

## Additional Options

The VulnAPI may support additional options for customizing scans or output formatting. Run `vulnapi -h` or `vulnapi help` command to view available options and their descriptions.
### Troubleshooting a Scan  Logs are written to stderr. `--verbose` (`-v`) logs each check and why it was skipped, `--debug` also logs every request and response with credentials redacted, and `--log-format json` prints them as JSON.

## Telemetry

The CLI collects anonymous usage data to help improve the tool: which command ran, the names (never the values) of the flags used, how the command exited and how long it took, the CLI version, OS and architecture, and basic resource usage, how often a command was mistyped (never what you typed), whether it crashed (never the crash message), plus a few counts and timings that never contain your input: the OpenAPI paths and operations scanned (by HTTP method), how many required header and cookie parameters they declare, the kinds of security scheme they use (with the bearer format when it is JWT) and whether the CLI supports them, how long it took to build the operations, how many operations each scan covers, which checks ran and on how many operations, the outcome of each check (passed, vulnerable, skipped or error, with the check's name and severity) and how many findings each scan reports by severity. Interactive runs also include a random install and session identifier, the shell and terminal emulator you run it in (from a fixed list) and whether its output is piped; runs in CI are fully anonymous. No tokens, targets, secrets or other input are collected. You can opt out of telemetry by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

## Complete CLI Help

To view the complete CLI help, execute the following command:

```bash
vulnapi -h
```

Here is the output of the help command:

```bash
vulnapi

Usage:
  vulnapi [command]

Available Commands:
  catalog     Browse the checks and findings of vulnapi offline
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  jwt         Generate JWT tokens
  scan        API Scan
  serve       Start the server

Flags:
  -h, --help          help for vulnapi
      --sqa-opt-out   Opt out of sending anonymous usage statistics and crash reports to help improve the tool

Use "vulnapi [command] --help" for more information about a command.
```

## Disclaimer

This scanner is provided for educational and informational purposes only. It should not be used for malicious purposes or to attack any system without proper authorization. Always respect the security and privacy of others.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to set up the project and add checks.

## Thanks

This project used the following open-source libraries:
* [jwtop](https://github.com/cerberauth/jwtop)
* [SecLists](https://github.com/danielmiessler/SecLists)
* [projectdiscovery/wappalyzergo](https://github.com/projectdiscovery/wappalyzergo)

## License

This repository is licensed under the [MIT License](https://github.com/cerberauth/vulnapi/blob/main/LICENSE) @ [CerberAuth](https://www.cerberauth.com/). You are free to use, modify, and distribute the contents of this repository for educational and testing purposes.
