"""Authorised, non-invasive DNS and HTTPS configuration checks."""

import email.parser
import email.policy
import hashlib
import ipaddress
import re
import secrets
import socket
import ssl
import time
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, Protocol, runtime_checkable

import dns.exception
import dns.resolver
import idna

from banglasecure_baseline.findings import Finding, Severity

DNS_QUERY_TIMEOUT_SECONDS = 2.0
DNS_LIFETIME_SECONDS = 4.0
CONNECT_TIMEOUT_SECONDS = 5.0
OVERALL_TIMEOUT_SECONDS = 20.0
CERTIFICATE_WARNING_DAYS = 30
_TOKEN_LENGTH = 43
_TOKEN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
_INTERNAL_SUFFIXES = frozenset(
    {
        "arpa",
        "example",
        "home",
        "internal",
        "invalid",
        "lan",
        "local",
        "localhost",
        "onion",
        "test",
    }
)
_SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-Frame-Options",
)


class WebCheckError(Exception):
    """Base class for safe, user-facing web-check failures."""


class InvalidDomainError(WebCheckError):
    """The supplied target is not a public DNS hostname."""


class VerificationError(WebCheckError):
    """The DNS ownership challenge could not be established."""


class NetworkConsentError(WebCheckError):
    """Explicit network consent was not supplied."""


class DNSCheckError(WebCheckError):
    """A DNS operation failed or returned malformed data."""


class UnsafeAddressError(WebCheckError):
    """The target resolves to an address that is not globally routable."""


class HTTPSCheckError(WebCheckError):
    """The pinned HTTPS check could not be completed safely."""


class TLSCertificateError(Exception):
    """The pinned TLS endpoint rejected certificate validation."""

    def __init__(self, verify_code: int | None) -> None:
        self.verify_code = verify_code
        super().__init__("TLS certificate validation failed.")


class Resolver(Protocol):
    """Small resolver interface to keep DNS behavior deterministic in tests."""

    timeout: float
    lifetime: float

    def resolve(self, qname: str, rdtype: str, *, lifetime: float) -> object:
        """Resolve one DNS record type."""


@runtime_checkable
class TXTRecord(Protocol):
    """TXT record interface exposed by dnspython."""

    strings: Sequence[bytes]


@runtime_checkable
class AddressRecord(Protocol):
    """A/AAAA record interface exposed by dnspython."""

    address: str


@dataclass(frozen=True, slots=True)
class HTTPSResponse:
    """Selected response metadata retained only for local assessment."""

    status: int
    headers: tuple[tuple[str, str], ...]
    certificate_not_after: str


@dataclass(frozen=True, slots=True)
class CheckAssessment:
    """A conservative structural result; it is not a security verdict."""

    state: Literal[
        "acceptable",
        "valid",
        "missing",
        "malformed",
        "duplicate",
        "weak",
        "unsupported",
    ]
    reason: str


def normalize_domain(domain: str) -> str:
    """Validate and IDNA-normalize a public DNS hostname without network access."""
    if not isinstance(domain, str) or not domain or domain != domain.strip():
        raise InvalidDomainError("Supply a hostname only, without a URL or surrounding spaces.")
    if any(character in domain for character in "/\\@:#?[]%") or "*" in domain:
        raise InvalidDomainError(
            "Supply a hostname only; URLs, ports, IP literals, and wildcards are not allowed."
        )
    if any(ord(character) < 33 or ord(character) == 127 for character in domain):
        raise InvalidDomainError("The hostname contains invalid characters.")

    candidate = domain[:-1] if domain.endswith(".") else domain
    if not candidate or candidate.endswith("."):
        raise InvalidDomainError("The hostname is malformed.")
    try:
        normalized = idna.encode(candidate, uts46=True, std3_rules=True).decode("ascii").lower()
    except idna.IDNAError:
        raise InvalidDomainError("The hostname is malformed.") from None

    labels = normalized.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 for label in labels):
        raise InvalidDomainError("Supply a fully qualified public domain name.")
    if len(normalized) > 253:
        raise InvalidDomainError("The hostname is too long.")
    if labels[-1] in _INTERNAL_SUFFIXES or all(label.isdecimal() for label in labels):
        raise InvalidDomainError("Local and special-use hostnames are not allowed.")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise InvalidDomainError("IP-literal targets are not allowed.")
    return normalized


def generate_verification_token(domain: str) -> tuple[str, str]:
    """Generate a high-entropy DNS token locally, without performing DNS."""
    normalized = normalize_domain(domain)
    return f"_banglasecure-verification.{normalized}", secrets.token_urlsafe(32)


def _new_resolver() -> Resolver:
    try:
        resolver = dns.resolver.Resolver(configure=True)
    except (OSError, dns.exception.DNSException):
        raise DNSCheckError("The system DNS resolver could not be configured.") from None
    resolver.timeout = DNS_QUERY_TIMEOUT_SECONDS
    resolver.lifetime = DNS_LIFETIME_SECONDS
    nameservers = resolver.nameservers
    if not nameservers:
        raise DNSCheckError("No DNS nameserver is configured for this assessment.")
    resolver.nameservers = nameservers[:1]
    resolver.retry_servfail = False
    return resolver


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DNSCheckError("The web assessment exceeded its overall time limit.")
    return remaining


def _resolve(
    resolver: Resolver,
    qname: str,
    rdtype: str,
    deadline: float,
    *,
    allow_no_answer: bool = False,
) -> object | None:
    lifetime = min(DNS_LIFETIME_SECONDS, _remaining(deadline))
    try:
        absolute_qname = qname if qname.endswith(".") else f"{qname}."
        return resolver.resolve(absolute_qname, rdtype, lifetime=lifetime)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        if allow_no_answer:
            return None
        raise VerificationError("The DNS verification record was not found.") from None
    except (dns.exception.Timeout, dns.resolver.NoNameservers):
        raise DNSCheckError("A DNS query timed out or could not be completed.") from None
    except dns.exception.DNSException:
        raise DNSCheckError("A DNS query failed.") from None


def _txt_records(answer: object | None) -> tuple[str, ...]:
    if answer is None:
        return ()
    records: list[str] = []
    try:
        for record in _iter_records(answer):
            if not isinstance(record, TXTRecord):
                raise DNSCheckError("DNS returned a malformed TXT record.")
            chunks = record.strings
            if not chunks:
                raise DNSCheckError("DNS returned a malformed TXT record.")
            if any(not isinstance(chunk, bytes) for chunk in chunks):
                raise DNSCheckError("DNS returned a malformed TXT record.")
            records.append(b"".join(chunks).decode("utf-8"))
    except (AttributeError, TypeError, UnicodeDecodeError):
        raise DNSCheckError("DNS returned a malformed TXT answer.") from None
    return tuple(records)


def _iter_records(answer: object) -> Iterator[object]:
    if not isinstance(answer, Iterable):
        raise DNSCheckError("DNS returned a malformed answer.")
    return iter(answer)


def _verify_challenge(resolver: Resolver, domain: str, token: str, deadline: float) -> None:
    if len(token) != _TOKEN_LENGTH or any(character not in _TOKEN_ALPHABET for character in token):
        raise VerificationError("The verification token is malformed.")
    answers = _resolve(
        resolver,
        f"_banglasecure-verification.{domain}",
        "TXT",
        deadline,
    )
    if not any(secrets.compare_digest(record, token) for record in _txt_records(answers)):
        raise VerificationError("The DNS verification token does not match.")


def _address_value(record: object, version: int) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        if not isinstance(record, AddressRecord):
            raise AttributeError
        value = ipaddress.ip_address(record.address)
    except (AttributeError, ValueError):
        raise DNSCheckError("DNS returned a malformed address record.") from None
    expected_version = 4 if version == 4 else 6
    if value.version != expected_version:
        raise DNSCheckError("DNS returned an address in the wrong record family.")
    return value


def _resolved_addresses(
    resolver: Resolver, domain: str, deadline: float
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for record_type, version in (("A", 4), ("AAAA", 6)):
        answer = _resolve(
            resolver,
            domain,
            record_type,
            deadline,
            allow_no_answer=True,
        )
        if answer is None:
            continue
        try:
            for record in _iter_records(answer):
                address = _address_value(record, version)
                checked_address = (
                    address.ipv4_mapped
                    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped
                    else address
                )
                routable = (
                    checked_address.is_global
                    and not checked_address.is_private
                    and not checked_address.is_loopback
                    and not checked_address.is_link_local
                    and not checked_address.is_multicast
                    and not checked_address.is_reserved
                    and not checked_address.is_unspecified
                )
                if not routable:
                    raise UnsafeAddressError(
                        "The domain resolves to a non-public IP address; assessment was refused."
                    )
                addresses.append(address)
        except TypeError:
            raise DNSCheckError("DNS returned a malformed address answer.") from None

    if not addresses:
        raise DNSCheckError("The domain has no usable A or AAAA address records.")
    return tuple(addresses)


def _parse_csp(value: str) -> tuple[CheckAssessment, dict[str, tuple[str, ...]]]:
    if not value.strip():
        return CheckAssessment("malformed", "The policy value is empty."), {}

    source_directives = {
        "base-uri",
        "child-src",
        "connect-src",
        "default-src",
        "font-src",
        "form-action",
        "frame-ancestors",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "object-src",
        "prefetch-src",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "worker-src",
    }
    valueless_directives = {"block-all-mixed-content", "upgrade-insecure-requests"}
    supported_directives = source_directives | valueless_directives
    meaningful_directives = {
        "base-uri",
        "default-src",
        "form-action",
        "frame-ancestors",
        "object-src",
        "script-src",
        "script-src-elem",
    }
    directives: dict[str, tuple[str, ...]] = {}
    unsupported = False
    segments = [segment.strip() for segment in value.split(";")]
    if segments and not segments[-1]:
        segments.pop()
    if not segments or any(not segment for segment in segments):
        return CheckAssessment("malformed", "The policy has an empty directive."), {}

    for segment in segments:
        parts = segment.split()
        name = parts[0].casefold()
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
            return CheckAssessment("malformed", "A directive name is malformed."), {}
        if name in directives:
            return CheckAssessment("malformed", "A directive is repeated."), {}
        if name not in supported_directives:
            unsupported = True
        values = tuple(parts[1:])
        if name in source_directives and not values:
            return CheckAssessment("malformed", "A directive has no value."), {}
        if name in valueless_directives and values:
            return CheckAssessment(
                "malformed", "A valueless directive has an unexpected value."
            ), {}
        if name in source_directives and any(not _valid_csp_source(token) for token in values):
            return CheckAssessment("malformed", "A source expression has invalid syntax."), {}
        if name == "frame-ancestors" and any(
            token.startswith("'") and token.casefold() not in {"'none'", "'self'"}
            for token in values
        ):
            return CheckAssessment("malformed", "A frame-ancestors keyword is not supported."), {}
        if name in source_directives and "'none'" in {token.casefold() for token in values}:
            if len(values) > 1:
                return CheckAssessment(
                    "weak", "The none source is combined with other source expressions."
                ), {}
        directives[name] = values

    if unsupported:
        return (
            CheckAssessment(
                "unsupported", "The policy contains directives outside the checked subset."
            ),
            directives,
        )
    if not meaningful_directives.intersection(directives):
        return (
            CheckAssessment("unsupported", "No supported content or framing directive was found."),
            directives,
        )

    for name in ("default-src", "script-src", "script-src-elem", "frame-ancestors"):
        values = directives.get(name, ())
        lowered = {token.casefold() for token in values}
        if (
            any("*" in token for token in lowered)
            or "'unsafe-inline'" in lowered
            or "'unsafe-eval'" in lowered
        ):
            return CheckAssessment(
                "weak", "A broad source or unsafe script keyword was found."
            ), directives
    return CheckAssessment("acceptable", "Supported CSP directive structure was found."), directives


def _valid_csp_source(value: str) -> bool:
    lowered = value.casefold()
    keywords = {
        "'none'",
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'strict-dynamic'",
        "'unsafe-hashes'",
        "'report-sample'",
        "'wasm-unsafe-eval'",
        "'unsafe-allow-redirects'",
    }
    if lowered in keywords or value == "*":
        return True
    if value.startswith("'"):
        return bool(
            re.fullmatch(r"'nonce-[A-Za-z0-9+/_=-]+'", value, re.IGNORECASE)
            or re.fullmatch(r"'sha(?:256|384|512)-[A-Za-z0-9+/]+={0,2}'", value, re.IGNORECASE)
        )
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*:", value):
        return True
    host_source = (
        r"(?:\*\.)?(?:\*|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)"
        r"(?::(?:\*|[0-9]+))?(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?"
    )
    return bool(
        re.fullmatch(host_source, value)
        or re.fullmatch(r"//" + host_source, value)
        or re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*://" + host_source, value)
    )


def _csp_has_supported_frame_protection(values: tuple[str, ...]) -> bool:
    if len(values) != 1:
        return False
    _, directives = _parse_csp(values[0])
    sources = directives.get("frame-ancestors", ())
    return len(sources) == 1 and sources[0].casefold() in {"'none'", "'self'"}


def _assess_hsts(value: str) -> CheckAssessment:
    directives: dict[str, str | None] = {}
    parts = [part.strip() for part in value.split(";")]
    if parts and not parts[-1]:
        parts.pop()
    if not parts or any(not part for part in parts):
        return CheckAssessment("malformed", "The HSTS value is empty or has an empty directive.")
    for part in parts:
        name, separator, raw_value = part.partition("=")
        name = name.strip().casefold()
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name) or name in directives:
            return CheckAssessment("malformed", "An HSTS directive is malformed or repeated.")
        if name in {"includesubdomains", "preload"}:
            if separator:
                return CheckAssessment("malformed", "A valueless HSTS directive has a value.")
            directives[name] = None
        elif name == "max-age":
            if not separator or not re.fullmatch(r"[0-9]+", raw_value.strip()):
                return CheckAssessment("malformed", "HSTS max-age must be a non-negative integer.")
            directives[name] = raw_value.strip()
        else:
            return CheckAssessment(
                "unsupported", "The HSTS value contains an unsupported directive."
            )
    if "max-age" not in directives:
        return CheckAssessment("malformed", "The required HSTS max-age directive is missing.")
    if directives["max-age"] == "0":
        return CheckAssessment("weak", "A zero HSTS max-age disables the policy.")
    return CheckAssessment("acceptable", "HSTS max-age is a positive integer.")


def _assess_permissions_policy(value: str) -> CheckAssessment:
    if not value.strip():
        return CheckAssessment("malformed", "The policy value is empty.")
    supported_features = {
        "accelerometer",
        "autoplay",
        "camera",
        "clipboard-read",
        "clipboard-write",
        "display-capture",
        "fullscreen",
        "geolocation",
        "gyroscope",
        "magnetometer",
        "microphone",
        "midi",
        "payment",
        "screen-wake-lock",
        "usb",
        "web-share",
    }
    features: set[str] = set()
    weak = False
    for directive in value.split(","):
        match = re.fullmatch(r"\s*([a-z][a-z0-9-]*)\s*=\s*\(([^()]*)\)\s*", directive)
        if match is None:
            return CheckAssessment("malformed", "A feature allowlist is malformed.")
        feature, raw_allowlist = match.groups()
        if feature in features:
            return CheckAssessment("malformed", "A feature is repeated.")
        if feature not in supported_features:
            return CheckAssessment("unsupported", "A feature is outside the checked subset.")
        features.add(feature)
        allowlist = raw_allowlist.split()
        if "*" in allowlist:
            weak = True
        elif any(token.casefold() not in {"self", "src"} for token in allowlist):
            return CheckAssessment(
                "unsupported", "An allowlist entry is outside the checked subset."
            )
    if weak:
        return CheckAssessment("weak", "A feature is allowed for every origin.")
    return CheckAssessment("acceptable", "Feature allowlists use the supported restricted forms.")


def _assess_header(name: str, values: tuple[str, ...]) -> CheckAssessment:
    if not values:
        return CheckAssessment("missing", "The response did not include this header.")
    if len(values) > 1:
        return CheckAssessment("unsupported", "Multiple header fields were returned.")
    value = values[0].strip()
    if not value:
        return CheckAssessment("malformed", "The header value is empty.")

    if name == "Strict-Transport-Security":
        return _assess_hsts(value)
    if name == "Content-Security-Policy":
        return _parse_csp(value)[0]
    if name == "X-Content-Type-Options":
        if value.casefold() == "nosniff":
            return CheckAssessment("acceptable", "The value is nosniff.")
        return CheckAssessment("unsupported", "Only the nosniff value is assessed.")
    if name == "X-Frame-Options":
        if value.casefold() in {"deny", "sameorigin"}:
            return CheckAssessment("acceptable", "The value restricts framing.")
        if value.casefold().startswith("allow-from"):
            return CheckAssessment("unsupported", "The legacy ALLOW-FROM form is not assessed.")
        return CheckAssessment("malformed", "The value is not DENY or SAMEORIGIN.")
    if name == "Referrer-Policy":
        policies = [item.strip().casefold() for item in value.split(",")]
        known = {
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "unsafe-url",
        }
        if not policies or any(policy not in known for policy in policies):
            return CheckAssessment("unsupported", "A referrer policy is outside the supported set.")
        if policies[-1] in {"unsafe-url", "no-referrer-when-downgrade"}:
            return CheckAssessment("weak", "The effective policy can disclose referrers broadly.")
        return CheckAssessment("acceptable", "The effective policy is in the supported set.")
    if name == "Permissions-Policy":
        return _assess_permissions_policy(value)
    return CheckAssessment("unsupported", "This header is not assessed.")


def _pinned_https_get(
    domain: str,
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    deadline: float,
) -> HTTPSResponse:
    raw_socket: socket.socket | None = None
    tls_socket: ssl.SSLSocket | None = None
    try:
        raw_socket = socket.create_connection(
            (str(address), 443),
            timeout=min(CONNECT_TIMEOUT_SECONDS, _remaining(deadline)),
        )
        raw_socket.settimeout(min(CONNECT_TIMEOUT_SECONDS, _remaining(deadline)))
        context = ssl.create_default_context()
        tls_socket = context.wrap_socket(raw_socket, server_hostname=domain)
        certificate = tls_socket.getpeercert()
        if not isinstance(certificate, dict):
            raise HTTPSCheckError("The TLS certificate expiry could not be read.")
        not_after = certificate.get("notAfter")
        if not isinstance(not_after, str):
            raise HTTPSCheckError("The TLS certificate expiry could not be read.")

        request = (
            f"GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: BanglaSecureBaseline/0.1\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        )
        tls_socket.settimeout(min(CONNECT_TIMEOUT_SECONDS, _remaining(deadline)))
        tls_socket.sendall(request.encode("ascii"))
        raw_headers = bytearray()
        while b"\r\n\r\n" not in raw_headers:
            tls_socket.settimeout(min(CONNECT_TIMEOUT_SECONDS, _remaining(deadline)))
            chunk = tls_socket.recv(4096)
            if not chunk:
                raise HTTPSCheckError("The HTTPS endpoint closed before sending response headers.")
            raw_headers.extend(chunk)
            if len(raw_headers) > 65_536:
                raise HTTPSCheckError("The HTTPS response headers exceeded the supported size.")

        header_bytes, _, _body_prefix = raw_headers.partition(b"\r\n\r\n")
        status_line, separator, header_lines = header_bytes.partition(b"\r\n")
        if not separator:
            raise HTTPSCheckError("The HTTPS endpoint returned malformed response headers.")
        try:
            status_parts = status_line.decode("ascii").split(" ", 2)
            if (
                len(status_parts) < 2
                or not status_parts[0].startswith("HTTP/")
                or len(status_parts[1]) != 3
                or not status_parts[1].isdigit()
            ):
                raise ValueError
            status = int(status_parts[1])
            parsed_headers = email.parser.BytesHeaderParser(policy=email.policy.HTTP).parsebytes(
                header_lines + b"\r\n\r\n"
            )
        except (UnicodeDecodeError, ValueError):
            raise HTTPSCheckError(
                "The HTTPS endpoint returned malformed response headers."
            ) from None
        if parsed_headers.defects:
            raise HTTPSCheckError("The HTTPS endpoint returned malformed response headers.")
        safe_headers: list[tuple[str, str]] = []
        security_header_names = {header.casefold() for header in _SECURITY_HEADERS}
        for name, value in parsed_headers.items():
            header_name = name.casefold()
            if header_name in security_header_names:
                safe_headers.append((name, value))
        return HTTPSResponse(
            status=status,
            headers=tuple(safe_headers),
            certificate_not_after=not_after,
        )
    except ssl.SSLCertVerificationError as error:
        raise TLSCertificateError(error.verify_code) from None
    except HTTPSCheckError:
        raise
    except (OSError, ssl.SSLError, ValueError, DNSCheckError):
        raise HTTPSCheckError("The pinned HTTPS request could not be completed.") from None
    finally:
        if tls_socket is not None:
            tls_socket.close()
        elif raw_socket is not None:
            raw_socket.close()


def _finding(
    check_id: str,
    title: str,
    summary_en: str,
    summary_bn: str,
    evidence: str,
    impact_en: str,
    impact_bn: str,
    remediation_en: str,
    remediation_bn: str,
    location: str,
    reference: str,
) -> Finding:
    digest = hashlib.sha256(f"{check_id}|{location}".encode()).hexdigest()[:16]
    return Finding(
        finding_id=f"WEB-{digest}",
        title=title,
        severity=Severity.UNASSESSED,
        category="web-configuration",
        summary_en=summary_en,
        summary_bn=summary_bn,
        safe_evidence=evidence,
        impact_en=impact_en,
        impact_bn=impact_bn,
        remediation_en=remediation_en,
        remediation_bn=remediation_bn,
        references=(reference,),
        location=location,
    )


def _header_finding(domain: str, header: str, assessment: CheckAssessment) -> Finding:
    guidance = {
        "Strict-Transport-Security": (
            "Use HSTS to instruct browsers to use HTTPS for this domain.",
            "এই ডোমেইনে HTTPS ব্যবহারে ব্রাউজারকে নির্দেশ দিতে HSTS ব্যবহার করুন।",
        ),
        "Content-Security-Policy": (
            "Define a Content Security Policy appropriate for the application.",
            "অ্যাপ্লিকেশনের উপযোগী Content Security Policy নির্ধারণ করুন।",
        ),
        "X-Content-Type-Options": (
            "Set X-Content-Type-Options to nosniff where compatible.",
            "সামঞ্জস্যপূর্ণ হলে X-Content-Type-Options-এ nosniff সেট করুন।",
        ),
        "Referrer-Policy": (
            "Set a Referrer-Policy that limits unnecessary referrer disclosure.",
            "অপ্রয়োজনীয় রেফারার তথ্য প্রকাশ সীমিত করতে Referrer-Policy সেট করুন।",
        ),
        "Permissions-Policy": (
            "Restrict browser features that the application does not need.",
            "অ্যাপ্লিকেশনের অপ্রয়োজনীয় ব্রাউজার ফিচার সীমিত করুন।",
        ),
        "X-Frame-Options": (
            "Use X-Frame-Options or CSP frame-ancestors to control framing.",
            "ফ্রেমে প্রদর্শন নিয়ন্ত্রণে X-Frame-Options অথবা CSP frame-ancestors ব্যবহার করুন।",
        ),
    }
    remediation_en, remediation_bn = guidance[header]
    state_text = {
        "valid": ("has supported structure", "সমর্থিত কাঠামো রয়েছে"),
        "missing": ("is missing", "অনুপস্থিত"),
        "malformed": ("is malformed", "ত্রুটিপূর্ণ"),
        "weak": ("is weak", "দুর্বল"),
        "unsupported": ("is unsupported", "অসমর্থিত"),
    }
    state_en, state_bn = state_text[assessment.state]
    if assessment.state == "missing":
        evidence = f"{header} is missing. Header values and response content were not retained."
        summary_en = f"The HTTPS response does not include {header}."
        summary_bn = f"HTTPS প্রতিক্রিয়ায় {header} হেডারটি নেই।"
    else:
        evidence = f"{header} assessment: {assessment.state}. {assessment.reason}"
        summary_en = f"The {header} header {state_en}."
        summary_bn = f"{header} হেডারটি {state_bn}।"
        if assessment.state == "malformed":
            remediation_en = f"Correct the {header} value using its documented syntax."
            remediation_bn = f"নথিভুক্ত সিনট্যাক্স অনুযায়ী {header} মানটি ঠিক করুন।"
        elif assessment.state == "weak":
            remediation_en = f"Review and strengthen the {header} policy for the application."
            remediation_bn = f"অ্যাপ্লিকেশনের জন্য {header} নীতিটি পর্যালোচনা ও শক্তিশালী করুন।"
        elif assessment.state == "unsupported":
            remediation_en = (
                f"Review the {header} value against current standards; "
                "this check does not assess it."
            )
            remediation_bn = f"বর্তমান মানদণ্ডে {header} মানটি পর্যালোচনা করুন; এই পরীক্ষা এটি যাচাই করে না।"
    return _finding(
        f"header-{header.casefold()}",
        f"HTTP security header {state_en}: {header}",
        summary_en,
        summary_bn,
        evidence,
        "Browser protections associated with this header may not be applied.",
        "এই হেডারের সঙ্গে সম্পর্কিত ব্রাউজার সুরক্ষা কার্যকর নাও হতে পারে।",
        remediation_en,
        remediation_bn,
        f"https://{domain}/",
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
    )


def _tls_finding(domain: str, *, expired: bool) -> Finding:
    if expired:
        title = "TLS certificate is expired"
        evidence = (
            "TLS validation rejected an expired certificate. HTTP security-header checks "
            "were not performed because the connection was not trusted."
        )
        summary_en = f"The HTTPS endpoint for {domain} presented an expired TLS certificate."
        summary_bn = f"{domain} HTTPS এন্ডপয়েন্টে মেয়াদোত্তীর্ণ TLS সার্টিফিকেট পাওয়া গেছে।"
        impact_en = "Browsers cannot establish a trusted HTTPS connection to the domain."
        impact_bn = "ব্রাউজার ডোমেইনটির সঙ্গে বিশ্বস্ত HTTPS সংযোগ স্থাপন করতে পারে না।"
        remediation_en = "Renew and deploy a valid certificate for the domain."
        remediation_bn = "ডোমেইনের জন্য বৈধ সার্টিফিকেট নবায়ন করে স্থাপন করুন।"
    else:
        title = "TLS certificate validation failed"
        evidence = (
            "TLS certificate validation failed; certificate details were not trusted. "
            "HTTP security-header checks were not performed because the connection was not trusted."
        )
        summary_en = f"The HTTPS endpoint for {domain} did not pass TLS certificate validation."
        summary_bn = f"{domain} HTTPS এন্ডপয়েন্ট TLS সার্টিফিকেট যাচাইয়ে উত্তীর্ণ হয়নি।"
        impact_en = "Clients may be unable to verify the identity of the HTTPS endpoint."
        impact_bn = "ক্লায়েন্ট HTTPS এন্ডপয়েন্টের পরিচয় যাচাই করতে ব্যর্থ হতে পারে।"
        remediation_en = "Correct the certificate chain, validity, and hostname coverage."
        remediation_bn = "সার্টিফিকেট চেইন, মেয়াদ এবং হোস্টনেম কভারেজ ঠিক করুন।"
    return _finding(
        "tls-certificate",
        title,
        summary_en,
        summary_bn,
        evidence,
        impact_en,
        impact_bn,
        remediation_en,
        remediation_bn,
        f"https://{domain}/",
        "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
    )


def _certificate_expiry_finding(domain: str, not_after: str) -> Finding | None:
    try:
        expires_at = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=UTC)
    except (OverflowError, OSError, ValueError):
        raise HTTPSCheckError("The TLS certificate expiry metadata was malformed.") from None
    now = datetime.now(UTC)
    if expires_at <= now or expires_at - now > timedelta(days=CERTIFICATE_WARNING_DAYS):
        return None
    date_text = expires_at.date().isoformat()
    return _finding(
        "tls-certificate-expiry",
        "TLS certificate expires soon",
        f"The validated TLS certificate expires on {date_text}.",
        f"যাচাইকৃত TLS সার্টিফিকেটটির মেয়াদ {date_text} তারিখে শেষ হবে।",
        f"Certificate expiry date: {date_text}.",
        "An expired certificate will prevent clients from establishing trusted HTTPS.",
        "সার্টিফিকেটের মেয়াদ শেষ হলে ক্লায়েন্ট বিশ্বস্ত HTTPS সংযোগ করতে পারবে না।",
        "Renew the certificate before its expiry date.",
        "মেয়াদ শেষ হওয়ার আগে সার্টিফিকেট নবায়ন করুন।",
        f"https://{domain}/",
        "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
    )


def _header_findings(domain: str, response: HTTPSResponse) -> tuple[Finding, ...]:
    header_values: dict[str, list[str]] = {}
    display_names = {header.casefold(): header for header in _SECURITY_HEADERS}
    for name, value in response.headers:
        normalized = name.casefold()
        if normalized in display_names:
            header_values.setdefault(normalized, []).append(value)

    values = {
        header: tuple(header_values.get(header.casefold(), [])) for header in _SECURITY_HEADERS
    }
    assessments = {header: _assess_header(header, values[header]) for header in _SECURITY_HEADERS}
    csp_protects_framing = _csp_has_supported_frame_protection(values["Content-Security-Policy"])

    findings: list[Finding] = []
    for header in _SECURITY_HEADERS:
        assessment = assessments[header]
        if assessment.state == "acceptable":
            continue
        if header == "X-Frame-Options" and csp_protects_framing:
            continue
        findings.append(_header_finding(domain, header, assessment))
    return tuple(findings)


def _spf_domain_spec(value: str) -> CheckAssessment:
    if not value:
        return CheckAssessment("malformed", "A domain-spec value is empty.")
    if "%" in value:
        return CheckAssessment("unsupported", "SPF macro expansion is outside the checked subset.")
    normalized = value[:-1] if value.endswith(".") else value
    labels = normalized.split(".")
    if (
        not normalized
        or len(normalized) > 253
        or any(
            not re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label)
            for label in labels
        )
    ):
        return CheckAssessment("malformed", "A domain-spec value has invalid syntax.")
    return CheckAssessment("valid", "The domain-spec has supported basic syntax.")


def _assess_spf_record(value: str) -> CheckAssessment:
    record = value.strip()
    match = re.fullmatch(r"(?i)v=spf1(?:[ \t]+(.*))?", record)
    if match is None:
        return CheckAssessment("malformed", "The SPF version tag or delimiter is malformed.")

    weak_all = False
    terms = match.group(1).split() if match.group(1) else []
    if not terms:
        return CheckAssessment("weak", "The SPF record contains no mechanisms.")
    for raw_term in terms:
        if "=" in raw_term:
            key, modifier_value = raw_term.split("=", 1)
            if key.casefold() not in {"redirect", "exp"}:
                return CheckAssessment(
                    "unsupported", "An SPF modifier is outside the checked subset."
                )
            domain_assessment = _spf_domain_spec(modifier_value)
            if domain_assessment.state != "valid":
                return domain_assessment
            continue

        qualifier = raw_term[0] if raw_term[:1] in {"+", "-", "~", "?"} else "+"
        term = raw_term[1:] if raw_term[:1] in {"+", "-", "~", "?"} else raw_term
        lowered = term.casefold()
        if lowered == "all":
            weak_all = weak_all or qualifier != "-"
            continue
        if lowered.startswith("ip4:") or lowered.startswith("ip6:"):
            version, address = lowered.split(":", 1)
            try:
                network = ipaddress.ip_network(address, strict=False)
            except ValueError:
                return CheckAssessment(
                    "malformed", f"The {version} mechanism has an invalid network."
                )
            if network.version != (4 if version == "ip4" else 6):
                return CheckAssessment(
                    "malformed", f"The {version} mechanism uses the wrong address family."
                )
            continue
        if lowered.startswith("include:") or lowered.startswith("exists:"):
            _, domain_spec = term.split(":", 1)
            domain_assessment = _spf_domain_spec(domain_spec)
            if domain_assessment.state != "valid":
                return domain_assessment
            continue
        mechanism = re.fullmatch(
            r"(?i)(a|mx|ptr)(?::([A-Za-z0-9_-][A-Za-z0-9._-]{0,252}))?(?:/(\d{1,2})?)?(?:/(\d{1,3}))?",
            term,
        )
        if mechanism is not None:
            name, domain_spec, ipv4_prefix, ipv6_prefix = mechanism.groups()
            if name.casefold() == "ptr":
                return CheckAssessment(
                    "unsupported", "The deprecated ptr mechanism is not assessed."
                )
            if domain_spec:
                domain_assessment = _spf_domain_spec(domain_spec)
                if domain_assessment.state != "valid":
                    return domain_assessment
            if ipv4_prefix and int(ipv4_prefix) > 32:
                return CheckAssessment("malformed", "An SPF IPv4 CIDR length exceeds 32.")
            if ipv6_prefix and int(ipv6_prefix) > 128:
                return CheckAssessment("malformed", "An SPF IPv6 CIDR length exceeds 128.")
            continue
        return CheckAssessment("malformed", "An SPF mechanism has unsupported syntax.")

    if weak_all:
        return CheckAssessment("weak", "The all mechanism does not use the fail qualifier.")
    return CheckAssessment(
        "valid",
        "The record has one version tag and supported basic term syntax; "
        "DNS mechanisms and policy effectiveness are not evaluated.",
    )


def _assess_spf(records: tuple[str, ...]) -> CheckAssessment:
    candidates = tuple(
        record.strip() for record in records if record.strip().casefold().startswith("v=spf")
    )
    if not candidates:
        return CheckAssessment("missing", "No SPF version-tag candidate was found.")
    if len(candidates) > 1:
        return CheckAssessment(
            "duplicate",
            f"Found {len(candidates)} SPF version-tag records; exactly one is permitted.",
        )
    return _assess_spf_record(candidates[0])


def _validate_dmarc_tag(name: str, value: str) -> CheckAssessment:
    lowered = value.casefold()
    if name in {"p", "sp"}:
        if lowered not in {"none", "quarantine", "reject"}:
            return CheckAssessment("malformed", f"The {name} tag has an invalid policy value.")
    elif name in {"adkim", "aspf"}:
        if lowered not in {"r", "s"}:
            return CheckAssessment("malformed", f"The {name} tag must be r or s.")
    elif name == "pct":
        if not re.fullmatch(r"[0-9]{1,3}", value) or not 0 <= int(value) <= 100:
            return CheckAssessment("malformed", "The pct tag must be an integer from 0 to 100.")
    elif name == "fo":
        modes = value.split(":")
        if not modes or any(mode.casefold() not in {"0", "1", "d", "s"} for mode in modes):
            return CheckAssessment(
                "malformed", "The fo tag contains an unsupported reporting option."
            )
    elif name == "ri":
        if not re.fullmatch(r"[0-9]+", value) or int(value) == 0:
            return CheckAssessment("malformed", "The ri tag must be a positive integer.")
    elif name in {"rua", "ruf"}:
        uris = [uri.strip() for uri in value.split(",")]
        if not uris or any(
            not uri.casefold().startswith("mailto:") or "@" not in uri[7:].split("!", 1)[0]
            for uri in uris
        ):
            return CheckAssessment(
                "unsupported", f"The {name} reporting URI is outside the checked subset."
            )
    elif name == "rf":
        if any(format_name.casefold() not in {"afrf", "iodef"} for format_name in value.split(":")):
            return CheckAssessment(
                "unsupported", "The rf reporting format is outside the checked subset."
            )
    else:
        return CheckAssessment("unsupported", f"The {name} tag is outside the checked subset.")
    return CheckAssessment("valid", f"The {name} tag has supported basic syntax.")


def _assess_dmarc_record(value: str) -> CheckAssessment:
    parts = [part.strip() for part in value.split(";")]
    if parts and not parts[-1]:
        parts.pop()
    if not parts or any(not part for part in parts):
        return CheckAssessment("malformed", "The DMARC record has an empty tag.")

    tags: dict[str, str] = {}
    for part in parts:
        name, separator, tag_value = part.partition("=")
        name = name.strip().casefold()
        tag_value = tag_value.strip()
        if not separator or not re.fullmatch(r"[a-z][a-z0-9]*", name) or not tag_value:
            return CheckAssessment("malformed", "A DMARC tag is malformed or empty.")
        if name in tags:
            return CheckAssessment("malformed", f"The {name} tag is repeated.")
        tags[name] = tag_value

    if next(iter(tags)) != "v" or tags["v"].casefold() != "dmarc1":
        return CheckAssessment("malformed", "The DMARC version tag must be first and equal DMARC1.")
    if "p" not in tags:
        return CheckAssessment("malformed", "The required DMARC p tag is missing.")

    for name, tag_value in tags.items():
        if name == "v":
            continue
        result = _validate_dmarc_tag(name, tag_value)
        if result.state != "valid":
            return result

    if tags["p"].casefold() == "none" or tags.get("sp", "").casefold() == "none":
        return CheckAssessment(
            "weak", "A none policy requests monitoring without quarantine or rejection."
        )
    if "pct" in tags and int(tags["pct"]) < 100:
        return CheckAssessment("weak", "The pct tag applies the policy to fewer than all messages.")
    return CheckAssessment(
        "valid",
        "The version, required policy tag, and supported tag structure are valid; "
        "alignment and mail delivery are not evaluated.",
    )


def _assess_dmarc(records: tuple[str, ...]) -> CheckAssessment:
    candidates = tuple(
        record.strip()
        for record in records
        if re.search(r"(?i)(?:^|;)\s*v\s*=\s*dmarc", record.strip())
    )
    if not candidates:
        return CheckAssessment("missing", "No DMARC version-tag candidate was found.")
    if len(candidates) > 1:
        return CheckAssessment(
            "duplicate",
            f"Found {len(candidates)} DMARC version-tag records; exactly one is permitted.",
        )
    return _assess_dmarc_record(candidates[0])


def _dns_record_finding(
    domain: str,
    *,
    record_name: str,
    record_type: str,
    assessment: CheckAssessment,
) -> Finding:
    state = assessment.state
    if state == "duplicate":
        title = f"Multiple {record_type} records are configured"
    else:
        title = f"{record_type} record is {state}"
    summary_en = f"The {record_type} record at {record_name} was classified as {state}."
    summary_bn = f"{record_name}-এর {record_type} রেকর্ডটি {state} হিসেবে শ্রেণিবদ্ধ হয়েছে।"
    evidence = f"{record_type} assessment: {state}. {assessment.reason}"
    if record_type == "SPF":
        if state == "missing":
            remediation_en = "Publish one SPF TXT record using the documented supported syntax."
            remediation_bn = "নথিভুক্ত সমর্থিত সিনট্যাক্সে একটি SPF TXT রেকর্ড প্রকাশ করুন।"
        elif state == "duplicate":
            remediation_en = "Merge authorised senders into exactly one SPF TXT record."
            remediation_bn = "অনুমোদিত প্রেরকদের ঠিক একটি SPF TXT রেকর্ডে একত্র করুন।"
        else:
            remediation_en = (
                "Correct the SPF record or review unsupported terms; this check does not "
                "evaluate DNS mechanisms or delivery behavior."
            )
            remediation_bn = (
                "SPF রেকর্ড ঠিক করুন বা অসমর্থিত টার্ম পর্যালোচনা করুন; এই পরীক্ষা "
                "DNS মেকানিজম বা ডেলিভারি আচরণ যাচাই করে না।"
            )
        reference = "https://www.rfc-editor.org/rfc/rfc7208"
    else:
        if state == "missing":
            remediation_en = "Publish one DMARC record with a valid version and p policy tag."
            remediation_bn = "বৈধ সংস্করণ ও p নীতিসহ একটি DMARC রেকর্ড প্রকাশ করুন।"
        elif state == "duplicate":
            remediation_en = "Consolidate the policy into exactly one DMARC TXT record."
            remediation_bn = "নীতিটি ঠিক একটি DMARC TXT রেকর্ডে একত্র করুন।"
        elif state == "weak":
            remediation_en = (
                "Review whether a quarantine or reject policy is appropriate after "
                "monitoring and alignment review."
            )
            remediation_bn = (
                "পর্যবেক্ষণ ও সামঞ্জস্য পর্যালোচনার পর quarantine বা reject নীতি উপযুক্ত কি না দেখুন।"
            )
        else:
            remediation_en = (
                "Correct the DMARC tags or review unsupported tags; this check does not "
                "evaluate alignment or reporting operations."
            )
            remediation_bn = (
                "DMARC ট্যাগ ঠিক করুন বা অসমর্থিত ট্যাগ পর্যালোচনা করুন; এই পরীক্ষা "
                "সামঞ্জস্য বা রিপোর্টিং কার্যক্রম যাচাই করে না।"
            )
        reference = "https://www.rfc-editor.org/rfc/rfc7489"
    return _finding(
        f"dns-{record_type.casefold()}",
        title + f" ({record_name})",
        summary_en,
        summary_bn,
        evidence,
        "Mail authentication behavior may be absent, ambiguous, or different from "
        "the intended policy.",
        "ইমেইল যাচাইকরণ অনুপস্থিত, দ্ব্যর্থক, বা প্রত্যাশিত নীতি থেকে ভিন্ন হতে পারে।",
        remediation_en,
        remediation_bn,
        f"dns://{record_name}/TXT",
        reference,
    )


def _mail_dns_findings(resolver: Resolver, domain: str, deadline: float) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    records = (
        (domain, "SPF", _assess_spf),
        (f"_dmarc.{domain}", "DMARC", _assess_dmarc),
    )
    for record_name, record_type, assessor in records:
        answer = _resolve(
            resolver,
            record_name,
            "TXT",
            deadline,
            allow_no_answer=True,
        )
        txt_records = _txt_records(answer)
        assessment = assessor(txt_records)
        if assessment.state != "valid":
            findings.append(
                _dns_record_finding(
                    domain,
                    record_name=record_name,
                    record_type=record_type,
                    assessment=assessment,
                )
            )
    return tuple(findings)


def _validate_token_argument(token: str | None) -> str:
    if token is None:
        raise VerificationError("A DNS verification token is required.")
    if len(token) != _TOKEN_LENGTH or any(character not in _TOKEN_ALPHABET for character in token):
        raise VerificationError("The verification token is malformed.")
    return token


def check_web_configuration(
    domain: str,
    *,
    verification_token: str | None,
    allow_network: bool,
) -> tuple[Finding, ...]:
    """Run bounded, verified DNS and HTTPS checks for a verified public domain."""
    normalized_domain = normalize_domain(domain)
    token = _validate_token_argument(verification_token)
    if not allow_network:
        raise NetworkConsentError(
            "Remote DNS and HTTPS checks require the explicit --allow-network option."
        )

    deadline = time.monotonic() + OVERALL_TIMEOUT_SECONDS
    resolver = _new_resolver()
    _verify_challenge(resolver, normalized_domain, token, deadline)
    addresses = _resolved_addresses(resolver, normalized_domain, deadline)

    findings: list[Finding] = []
    try:
        response = _pinned_https_get(
            normalized_domain,
            addresses[0],
            deadline,
        )
    except TLSCertificateError as error:
        findings.append(_tls_finding(normalized_domain, expired=error.verify_code == 10))
    except HTTPSCheckError:
        raise
    else:
        if 300 <= response.status < 400:
            raise HTTPSCheckError(
                "The HTTPS endpoint returned a redirect; redirects are not followed."
            )
        expiry_finding = _certificate_expiry_finding(
            normalized_domain,
            response.certificate_not_after,
        )
        if expiry_finding is not None:
            findings.append(expiry_finding)
        findings.extend(_header_findings(normalized_domain, response))

    findings.extend(_mail_dns_findings(resolver, normalized_domain, deadline))
    return tuple(findings)
