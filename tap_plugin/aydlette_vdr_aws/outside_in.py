"""The outside-in observer: what an attacker on the internet reaches (REQ-IRV-3, REQ-IRV-11). No Django.

Inside-out reads configuration and says a path should exist. Outside-in tries it: for every resource with an internet
endpoint, it opens a TLS connection to the endpoint's hostname (SNI set, so a result behind a shared edge like CloudFront
is attributed to its hostname, REQ-IRV-11) and sends one `GET /`.

| Reply | Verdict |
|---|---|
| Any HTTP response | path |
| S3 replies `AccessDenied` | no path: the S3 front door answers everyone, the bucket does not |
| S3 redirects | followed once to the region S3 names (`x-amz-bucket-region`); unresolved, no answer |
| execute-api replies 403 `Forbidden` | no path: the answer of a disabled default endpoint |
| The name does not resolve, or the connection is refused | no path (an EC2 address refusing 443: no answer, its open ports may be others) |
| Timeout, network unreachable, any other error | no answer: the component stays unobserved and G7 shows it |

A failed probe is never read as "no path": that would let a broken network lower a rating. The probe tests reachability,
not trust: it does not verify certificates and reads at most 512 bytes. It never sends credentials.

Endpoints come from aws_core's facts:

| Resource | Hostnames probed |
|---|---|
| CloudFront distribution | its domain name and every alias |
| API Gateway HTTP API, and each stage (through `DEPLOYS_API`) | the execute-api endpoint, at the stage's path (`/` for `$default`, else `/<stage>/`) |
| API Gateway REST API | `<id>.execute-api.<region>.amazonaws.com` |
| API Gateway custom domain name | the domain name |
| EC2 instance with a public IP | the address |
| Lambda function URL, and its function | the URL's host |
| Cognito user pool with a domain | `<domain>.auth.<region>.amazoncognito.com`, path `/login` |
| ALB / ELB | its DNS name |
| S3 bucket | the path-style URL `s3.amazonaws.com/<bucket>/`, then the bucket's region if S3 redirects |

A resource with no public name or address has nothing to probe, and that is the outside-in answer for it: no path
(`nothing_to_probe`). It is given only where aws_core's facts show there is none: a type reached only through the AWS
API, a Lambda function with no function URL, and an EC2 instance with no public address. It is dated by when aws_core
read the resource, because it rests on that read and on no probe. Every other resource without a target gets no answer.
"""

from __future__ import annotations

import os
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlparse

from .observe import AWS, NO_PUBLIC_ENDPOINT, Edge, Found, Resource

TIMEOUT_SECONDS = 10.0
MAX_BODY = 512
#: Set to "true" when the probe's source address is on an allowlist of the system it probes (REQ-IRV-11).
ALLOWLISTED_ENV = "AYDLETTE_VDR_PROBE_ALLOWLISTED"
#: The method of an answer that rests on aws_core's facts and on no probe: there is no name or address to connect to.
NOTHING_TO_PROBE = "outside-in-nothing-to-probe"


@dataclass(frozen=True)
class Target:
    entity_id: str
    host: str
    path: str = "/"
    kind: str = "https"  # https | s3 | execute-api | ec2


@dataclass(frozen=True)
class Reply:
    """What one probe got: an HTTP status and the start of the body, or an error class."""

    status: int | None = None
    body: bytes = b""
    error: str | None = None  # nxdomain | refused | timeout | unreachable | tls | other
    headers: tuple[tuple[str, str], ...] = ()  # lower-cased names

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k == name), None)


def allowlisted() -> bool:
    return os.environ.get(ALLOWLISTED_ENV, "false").strip().lower() == "true"


def _host(url: str | None) -> str | None:
    if not url:
        return None
    return urlparse(url if "//" in url else f"https://{url}").hostname


def targets(resources: list[Resource], edges: list[Edge]) -> list[Target]:
    by_id = {r.entity_id: r for r in resources}
    out: list[Target] = []
    url_by_fn = {
        r.fields.get("function_arn"): _host(r.fields.get("function_url"))
        for r in resources
        if r.entity_type == AWS + "lambda_function_url"
    }
    api_host: dict[str, str] = {}
    for r in resources:
        t, f, cfg = r.entity_type, r.fields, r.configuration or {}
        if t == AWS + "cloudfront_distribution":
            hosts = [f.get("domain_name") or cfg.get("DomainName"), *((cfg.get("Aliases") or {}).get("Items") or [])]
            out += [Target(r.entity_id, h) for h in dict.fromkeys(h for h in hosts if h)]
        elif t in (AWS + "apigateway_http_api", AWS + "apigateway_rest_api"):
            h = _host(f.get("api_endpoint") or cfg.get("ApiEndpoint"))
            region = (f.get("rest_api_arn") or r.arn or "").split(":")[3:4]
            if not h and f.get("rest_api_id") and region and region[0]:
                h = f"{f['rest_api_id']}.execute-api.{region[0]}.amazonaws.com"
            if h:
                api_host[r.entity_id] = h
                out.append(Target(r.entity_id, h, kind="execute-api"))
        elif t == AWS + "lambda_function_url":
            h = _host(f.get("function_url"))
            if h:
                out.append(Target(r.entity_id, h))
        elif t == AWS + "lambda":
            h = url_by_fn.get(f.get("function_arn") or r.arn)
            if h:
                out.append(Target(r.entity_id, h))
        elif t == AWS + "cognito_user_pool":
            domain, region = f.get("domain") or cfg.get("Domain"), (r.arn or "").split(":")[3:4]
            if domain and region:
                out.append(Target(r.entity_id, f"{domain}.auth.{region[0]}.amazoncognito.com", "/login"))
        elif t == AWS + "apigateway_domain_name":
            if r.name:
                out.append(Target(r.entity_id, r.name))
        elif t == AWS + "ec2_instance":
            ip = f.get("public_ip") or cfg.get("PublicIpAddress")
            if ip:
                out.append(Target(r.entity_id, str(ip), kind="ec2"))
        elif t in (AWS + "alb", AWS + "elb"):
            if f.get("dns_name"):
                out.append(Target(r.entity_id, str(f["dns_name"])))
        elif t == AWS + "s3_bucket":
            # aws_core sweeps S3 globally and records no bucket region: start at the global endpoint, and
            # observe_all follows S3's x-amz-bucket-region answer once.
            bucket_region = f.get("region") or cfg.get("Region")
            host = f"s3.{bucket_region}.amazonaws.com" if bucket_region else "s3.amazonaws.com"
            out.append(Target(r.entity_id, host, f"/{f.get('name') or r.name}/", kind="s3"))
    for e in edges:
        if e.edge_type == "DEPLOYS_API__aws_core" and e.target in api_host and e.source in by_id:
            stage = by_id[e.source].fields.get("stage_name") or (by_id[e.source].configuration or {}).get("StageName")
            path = "/" if stage in (None, "", "$default") else f"/{stage}/"
            out.append(Target(e.source, api_host[e.target], path, kind="execute-api"))
    return out


def nothing_to_probe(r: Resource) -> str | None:
    """Why a resource with no target has no public name or address to connect to, or None when that cannot be said."""
    t, f, cfg = r.entity_type, r.fields, r.configuration or {}
    if t in NO_PUBLIC_ENDPOINT:
        return "no public name or address: reached only through the AWS API"
    if t == AWS + "lambda":
        return "no public name or address: the function has no function URL"
    if t == AWS + "ec2_instance":
        ipv6 = [
            a
            for ni in cfg.get("NetworkInterfaces") or []
            if isinstance(ni, dict)
            for a in ni.get("Ipv6Addresses") or []
        ]
        if not (f.get("public_ip") or cfg.get("PublicIpAddress") or ipv6):
            return "no public name or address: the instance has no public IP address"
    return None


def probe(target: Target, timeout: float = TIMEOUT_SECONDS) -> Reply:
    """One TLS connection and one GET. Never raises."""
    try:
        infos = socket.getaddrinfo(target.host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return Reply(
            error="nxdomain" if exc.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)) else "other"
        )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # reachability, not trust
    last = "other"
    for family, socktype, proto, _canon, addr in infos[:2]:
        try:
            with socket.socket(family, socktype, proto) as raw:
                raw.settimeout(timeout)
                raw.connect(addr)
                with ctx.wrap_socket(raw, server_hostname=target.host) as tls:
                    request = (
                        f"GET {target.path} HTTP/1.1\r\nHost: {target.host}\r\nUser-Agent: aydlette-vdr-outside-in\r\n"
                        "Accept: */*\r\nConnection: close\r\n\r\n"
                    )
                    tls.sendall(request.encode())
                    data = b""
                    while len(data) < MAX_BODY + 4096:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                        if b"\r\n\r\n" in data and len(data.split(b"\r\n\r\n", 1)[1]) >= MAX_BODY:
                            break
            head, _, body = data.partition(b"\r\n\r\n")
            parts = head.split(b" ", 2)
            if len(parts) >= 2 and parts[0].startswith(b"HTTP/") and parts[1].isdigit():
                headers = tuple(
                    (k.strip().lower(), v.strip())
                    for k, _, v in (line.decode("latin-1").partition(":") for line in head.split(b"\r\n")[1:])
                    if k
                )
                return Reply(status=int(parts[1]), body=body[:MAX_BODY], headers=headers)
            last = "other"
        except ConnectionRefusedError:
            last = "refused"
        except TimeoutError:
            last = "timeout"
        except ssl.SSLError:
            last = "tls"
        except OSError:
            last = "unreachable"
    return Reply(error=last)


def verdict(target: Target, reply: Reply) -> bool | None:
    """True: a path. False: no path. None: no answer (the probe failed).

    Any HTTP response is a path, a 401 or 404 included: the question is whether a request arrives, not whether it is
    let in, and a vulnerability in whatever answered is reachable either way. The two exceptions are replies that come
    from AWS's shared front door and not from the resource: S3's AccessDenied and execute-api's Forbidden. Reading those
    as a path would call every private bucket reachable."""
    if reply.status is not None:
        if target.kind == "s3" and reply.status == 403 and b"AccessDenied" in reply.body:
            return False
        if target.kind == "s3" and 300 <= reply.status < 400:
            return None  # S3 sent us elsewhere; observe_all follows a region redirect once
        if target.kind == "execute-api" and reply.status == 403 and b'"Forbidden"' in reply.body:
            return False
        return True
    if target.kind == "ec2" and reply.error == "refused":
        return None  # 443 refused says nothing about the instance's other open ports
    if reply.error in ("nxdomain", "refused"):
        return False
    return None


def _describe(target: Target, reply: Reply) -> str:
    where = f"https://{target.host}{target.path}"
    return f"{where} -> HTTP {reply.status}" if reply.status is not None else f"{where} -> {reply.error}"


def observe_all(
    resources: list[Resource], edges: list[Edge], prober: Callable[[Target], Reply] = probe
) -> tuple[list[Found], list[str]]:
    """One outside-in answer per resource with an endpoint, and the resources left unanswered.

    A resource answers "path" when any of its hostnames does, "no path" when every hostname answered no; a resource with
    any unanswered hostname and no path stays unanswered. A resource with no endpoint at all answers "no path" where
    `nothing_to_probe` can say there is nothing to connect to.
    """
    per: dict[str, list[tuple[Target, Reply, bool | None]]] = {}
    for t in targets(resources, edges):
        reply = prober(t)
        region = reply.header("x-amz-bucket-region") if t.kind == "s3" else None
        if region and reply.status is not None and 300 <= reply.status < 400:
            t = Target(t.entity_id, f"s3.{region}.amazonaws.com", t.path, kind="s3")
            reply = prober(t)
        per.setdefault(t.entity_id, []).append((t, reply, verdict(t, reply)))
    found: list[Found] = []
    unanswered: list[str] = []
    # One reachable hostname makes the resource reachable. "No path" needs every hostname to say no: a hostname that
    # did not answer might be the open one, so the resource stays unanswered and nothing is lowered on it.
    for eid, results in per.items():
        evidence = "; ".join(_describe(t, r) for t, r, _ in results)
        if any(v is True for *_, v in results):
            found.append(Found(eid, "internet-path", True, "outside-in-probe", evidence))
        elif all(v is False for *_, v in results):
            found.append(Found(eid, "internet-path", False, "outside-in-probe", evidence))
        else:
            unanswered.append(f"{eid}: {evidence}")
    for r in resources:
        why = None if r.entity_id in per else nothing_to_probe(r)
        if why:
            when = {"observed_at": r.observed_at.isoformat()} if r.observed_at else {}
            found.append(Found(r.entity_id, "internet-path", False, NOTHING_TO_PROBE, why, extra=when))
    return found, unanswered
