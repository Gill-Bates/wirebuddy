#!/usr/bin/env python3
#
# app/dns/custom_rules.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Custom DNS rules with AdGuard-compatible syntax.

Supported syntax:
  ||example.com^        Block example.com and all subdomains
  @@||example.com^      Allow (whitelist) — overrides blocks
  ||ads*.example.com^   Wildcard block (* matches any characters)
  /regex/               Regex-based matching (substring match, case-insensitive)
  ! comment             Comment line (ignored)
  # comment             Comment line (ignored)
  (empty lines)         Ignored

Matching semantics:
  - Domain rules (||domain^): Match exact domain AND all subdomains
  - Wildcard rules: Match against full domain AND all parent segments
  - Regex rules: Substring match (re.search), case-insensitive

Priority:
  - Allow rules ALWAYS override block rules (whitelist wins)

Enforcement caveat (wildcard/regex BLOCK rules only):
  Exact domain block rules are translated into Unbound `local-zone` entries
  (see unbound_blocklist.apply_custom_rules()) and are genuinely enforced by
  the resolver before it answers. Wildcard and regex BLOCK rules have no
  equivalent Unbound primitive; they are only evaluated in the ingestion
  parser AFTER Unbound already replied (see ingestion_parser.py), purely for
  query-log visibility. They do not prevent resolution. Wildcard/regex ALLOW
  rules are unaffected by this — they only ever suppress the exact-domain
  block set, which is checked before the resolver replies.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import NamedTuple

_log = logging.getLogger(__name__)

# Safety limits
MAX_REGEX_PATTERN_LENGTH = 500  # Prevent ReDoS with overly complex patterns

__all__ = [
	"ParseError",
	"ParsedRule",
	"RuleAction",
	"apply_custom_rules",
	"canonical_rule_key",
	"canonical_rule_text",
	"get_custom_allow_rules",
	"get_custom_block_rules",
	"normalize_client_scope",
	"parse_rules",
	"resolve_effective_action",
	"rule_applies_to_client",
]


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


class RuleAction(StrEnum):
	"""Rule action type."""

	BLOCK = "block"
	ALLOW = "allow"


class ParseError(NamedTuple):
	"""A single parse error with line number."""

	line: int
	text: str
	error: str


@dataclass
class ParsedRule:
	"""A single parsed custom DNS rule."""

	action: RuleAction
	raw: str  # Original rule text
	# Optional client scope in canonical CIDR format (e.g. 10.0.0.2/32)
	client_scope: str | None = None
	# Exact domain match (normalized, no trailing dot)
	domain: str | None = None
	# Wildcard pattern (fnmatch-style, lowercase)
	wildcard: str | None = None
	# Precompiled wildcard regex for hot-path matching
	_wildcard_re: re.Pattern[str] | None = field(default=None, init=False, repr=False)
	# Compiled regex pattern
	regex: re.Pattern[str] | None = field(default=None, repr=False)

	def __post_init__(self) -> None:
		if self.wildcard is not None:
			self._wildcard_re = re.compile(fnmatch.translate(self.wildcard))

	def matches(self, domain: str) -> bool:
		"""Check if this rule matches the given domain.

		Matching rules:
		  - Exact domain: matches domain itself AND all subdomains
		  - Wildcard: fnmatch against full domain AND each parent segment
		  - Regex: substring search (re.search), case-insensitive
		"""
		d = domain.lower().rstrip(".")
		if self.domain is not None:
			# Exact match or subdomain match
			if d == self.domain:
				return True
			return d.endswith("." + self.domain)
		if self.wildcard is not None:
			# Match against full domain and all parent segments
			# e.g., ||ads*.com^ should match "ads1.com" and "sub.ads1.com"
			parts = d.split(".")
			matcher = self._wildcard_re
			for i in range(len(parts)):
				candidate = ".".join(parts[i:])
				if matcher is not None and matcher.match(candidate):
					return True
			return False
		if self.regex is not None:
			# Substring match (consistent with AdGuard behavior)
			return bool(self.regex.search(d))
		return False


def normalize_client_scope(value: str) -> str:
	"""Normalize client scope to canonical CIDR.

	Examples:
	  10.0.0.5     -> 10.0.0.5/32
	  fd13::2      -> fd13::2/128
	  10.0.0.0/24  -> 10.0.0.0/24
	"""
	text = str(value or "").strip()
	if not text:
		raise ValueError("client scope must not be empty")
	# An IPv6 zone id is free text that would end up verbatim in the Unbound config.
	if "%" in text:
		raise ValueError("client scope must not contain a zone id")
	if "/" in text:
		net = ipaddress.ip_network(text, strict=False)
		return str(net)
	ip = ipaddress.ip_address(text)
	if ip.version == 4:
		return f"{ip}/32"
	return f"{ip}/128"


def resolve_effective_action(domain: str, client_ip: str, rules: list[ParsedRule]) -> RuleAction | None:
	"""Return the single effective action for (domain, client_ip), or None.

	One precedence rule for every consumer (the Unbound config generator and
	the ingestion log parser), so the resolver's decision and what the config
	actually enforces can never disagree:

	  ALLOW wins always. If any ALLOW rule that applies to this client matches
	  the domain — global or client-scoped — the effective action is ALLOW,
	  even when a client-scoped BLOCK also matches. Only when no such ALLOW
	  matches does a matching BLOCK take effect. None means no rule matched.
	"""
	matched_block = False
	for rule in rules:
		if not rule_applies_to_client(rule, client_ip):
			continue
		if not rule.matches(domain):
			continue
		if rule.action == RuleAction.ALLOW:
			return RuleAction.ALLOW
		matched_block = True
	return RuleAction.BLOCK if matched_block else None


def rule_applies_to_client(rule: ParsedRule, client_ip: str) -> bool:
	"""Return True when rule scope matches the query client IP.

	- Global rules (no client_scope) apply to all clients.
	- Client-scoped rules apply only if client IP is inside the scoped CIDR.
	"""
	if rule.client_scope is None:
		return True
	if not client_ip:
		return False
	try:
		ip_obj = ipaddress.ip_address(client_ip.strip())
		net = ipaddress.ip_network(rule.client_scope, strict=False)
		return ip_obj in net
	except ValueError:
		return False


def canonical_rule_key(rule: ParsedRule) -> tuple[str, str, str | None]:
	"""Canonical key used for duplicate detection and conflict checks."""
	return (rule.action.value, _canonical_target(rule), rule.client_scope)


def _canonical_target(rule: ParsedRule) -> str:
	"""Return canonical target without action for conflict detection."""
	if rule.domain is not None:
		return f"domain:{rule.domain}"
	if rule.wildcard is not None:
		return f"wildcard:{rule.wildcard}"
	if rule.regex is not None:
		return f"regex:{rule.regex.pattern}"
	return "unknown:"


def canonical_rule_text(action: RuleAction, domain: str, client_scope: str | None = None) -> str:
	"""Build canonical text form for exact-domain rules only."""
	prefix = "@@" if action == RuleAction.ALLOW else ""
	base = f"{prefix}||{domain.lower().rstrip('.')}^"
	if client_scope:
		return f"{base}$client={normalize_client_scope(client_scope)}"
	return base


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

# Looser pattern for initial capture; validation happens after
_ADGUARD_DOMAIN_RE = re.compile(
	r"^\|\|"  # Leading ||
	r"([a-z0-9.*_-]+)"  # Domain pattern (may include wildcard *)
	r"\^$",  # Trailing ^
	re.IGNORECASE,
)

# Valid DNS label for custom-rule parsing.
# Note: underscores are accepted pragmatically for labels like "_dmarc".
_VALID_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$|^[a-z0-9]$")

# Structural guard against catastrophic backtracking. A post-hoc wall-clock
# probe cannot protect anything — Python's re runs compiled.search()
# synchronously and uncancellably, so a pathological pattern blows the whole
# time budget *before* the elapsed check ever runs (e.g. /(a{0,10}){10}b/ ran
# for seconds and had to be killed by an external process timeout, while the
# internal 0.05s value measured nothing). The only reliable defense in pure
# stdlib re is to reject the grammar that enables exponential blow-up, so the
# accepted language is structurally linear-ish and never needs a timeout.
#
# A quantifier token covers every repetition form: + * ? and {n} {n,} {n,m}.
_QUANTIFIER = r"(?:[+*?]|\{\d+(?:,\d*)?\})"

# A group body token: anything but parentheses, or an escaped char. Nested
# groups are rejected separately below, so the body is single-level here.
_GROUP_BODY = r"(?:[^()\\]|\\.)*"

# Nested quantification: a quantifier applied to a group whose body ALREADY
# contains a quantifier — the (x{a,b}){c,d} / (a+)+ family. Catching {n,m}
# inside the group (not only + and *) is what the old heuristic missed and
# what the probe was wrongly relied on to backstop.
_NESTED_REGEX_QUANTIFIER_RE = re.compile(r"\(" + _GROUP_BODY + _QUANTIFIER + _GROUP_BODY + r"\)" + _QUANTIFIER)

# Quantified alternation: /(a|a)+b/, /(a|aa){25}b/ — overlapping alternatives
# under a group quantifier, exponential even with no quantifier inside the parens.
_QUANTIFIED_ALTERNATION_RE = re.compile(r"\(" + _GROUP_BODY + r"\|" + _GROUP_BODY + r"\)" + _QUANTIFIER)

# Nested capturing/grouping is itself a prerequisite for most catastrophic
# patterns and is not needed by domain-matching rules, so a group that
# contains another group is rejected outright rather than analysed further.
_NESTED_GROUP_RE = re.compile(r"\((?:[^()\\]|\\.)*\(")


# Group-free patterns backtrack polynomially (/a+a+a+a+a+a+b/ is O(n^k) on a-heavy
# names) or exponentially (/a?a?a?...aaa/), so the number of repetition operators
# is capped as well. Domain-matching rules need only a handful.
_MAX_UNBOUNDED_QUANTIFIERS = 3
_MAX_QUANTIFIERS = 8
_BRACE_QUANTIFIER_RE = re.compile(r"\{(\d+)(?:(,)(\d*))?\}")
# A bounded upper limit above this counts as unbounded for the cap.
_BRACE_UNBOUNDED_FROM = 8


def _count_regex_quantifiers(pattern: str) -> tuple[int, int]:
	"""Return ``(unbounded, total)`` repetition operators outside classes/escapes."""
	unbounded = total = 0
	i = 0
	n = len(pattern)
	in_class = False
	prev_quantifier = False
	while i < n:
		ch = pattern[i]
		if ch == "\\":
			i += 2
			prev_quantifier = False
			continue
		if in_class:
			if ch == "]":
				in_class = False
			i += 1
			continue
		if ch == "[":
			in_class = True
			i += 1
			prev_quantifier = False
			continue
		if ch in "+*?":
			# "(?:" opens a group; "+?"/"*?"/"??"/"++" are lazy/possessive suffixes.
			is_group_flag = ch == "?" and i > 0 and pattern[i - 1] == "("
			if not is_group_flag and not prev_quantifier:
				total += 1
				if ch != "?":
					unbounded += 1
				prev_quantifier = True
				i += 1
				continue
			prev_quantifier = False
			i += 1
			continue
		if ch == "{":
			m = _BRACE_QUANTIFIER_RE.match(pattern, i)
			if m is not None and not prev_quantifier:
				total += 1
				upper = m.group(3)
				if (m.group(2) and (not upper or int(upper) >= _BRACE_UNBOUNDED_FROM)) or (not m.group(2) and int(m.group(1)) >= _BRACE_UNBOUNDED_FROM):
					unbounded += 1
				prev_quantifier = True
				i = m.end()
				continue
		prev_quantifier = False
		i += 1
	return unbounded, total


def _regex_structure_is_unsafe(pattern: str) -> str | None:
	"""Return a rejection reason when *pattern* permits catastrophic backtracking.

	Grammar reduction, not timing: the checks reject the nesting/overlap shapes
	that cause exponential matching, so an accepted pattern needs no runtime
	timeout (which stdlib re cannot provide anyway).
	"""
	if _NESTED_GROUP_RE.search(pattern):
		return "Potentially unsafe regex (nested groups)"
	if _NESTED_REGEX_QUANTIFIER_RE.search(pattern):
		return "Potentially unsafe regex (nested quantifiers)"
	if _QUANTIFIED_ALTERNATION_RE.search(pattern):
		return "Potentially unsafe regex (quantified alternation)"
	unbounded, total = _count_regex_quantifiers(pattern)
	if unbounded > _MAX_UNBOUNDED_QUANTIFIERS or total > _MAX_QUANTIFIERS:
		return "Potentially unsafe regex (too many repetition operators)"
	return None


def _parse_rule_options(options_raw: str, *, lineno: int, text: str) -> tuple[str | None, ParseError | None]:
	"""Parse optional rule suffix options (currently only client=...)."""
	client_scope: str | None = None
	for raw_option in options_raw.split(","):
		option = raw_option.strip()
		if not option:
			continue
		if not option.startswith("client="):
			return None, ParseError(
				line=lineno,
				text=text,
				error=f"Unsupported rule option: {option}",
			)
		client_raw = option.split("=", 1)[1].strip()
		try:
			client_scope = normalize_client_scope(client_raw)
		except ValueError as exc:
			return None, ParseError(line=lineno, text=text, error=f"Invalid client scope: {exc}")
	return client_scope, None


def _split_regex_body_and_options(body: str) -> tuple[str, str | None] | None:
	"""Split '/regex/' and optional '$options' without breaking '$' inside regex.

	Returns (regex_literal, options_raw_or_none), or None when body is not a
	proper regex-literal rule.
	"""
	if not body.startswith("/"):
		return None

	escaped = False
	closing_index = -1
	for idx, ch in enumerate(body[1:], start=1):
		if escaped:
			escaped = False
			continue
		if ch == "\\":
			escaped = True
			continue
		if ch == "/":
			closing_index = idx
			break

	if closing_index <= 0:
		return None

	regex_literal = body[: closing_index + 1]
	suffix = body[closing_index + 1 :]
	if not suffix:
		return regex_literal, None
	if not suffix.startswith("$"):
		return None
	return regex_literal, suffix[1:]


def _validate_domain_pattern(pattern: str, is_wildcard: bool) -> str | None:
	"""Validate a domain pattern. Returns error message or None if valid."""
	if not pattern:
		return "Empty domain pattern"

	if ".." in pattern:
		return "Invalid domain: consecutive dots"

	# Must have at least one dot (TLD required)
	if "." not in pattern:
		return "Domain must have at least two labels (e.g. example.com)"

	labels = pattern.split(".")

	for label in labels:
		if not label:
			return "Invalid domain: empty label"
		if len(label) > 63:
			return f"Label too long: {label!r}"

		# For wildcard patterns, allow * in labels
		if is_wildcard and "*" in label:
			test_label = label.replace("*", "a")
			if not _VALID_LABEL_RE.fullmatch(test_label):
				return f"Invalid wildcard label: {label!r}"
		elif not _VALID_LABEL_RE.fullmatch(label):
			return f"Invalid domain label: {label!r}"

	return None


def _parse_single_rule(text: str, lineno: int) -> ParsedRule | ParseError:
	"""Parse one rule line. Returns ParsedRule on success, ParseError on failure."""
	text = text.strip()
	client_scope = None

	# Determine action (allow vs block)
	if text.startswith("@@"):
		action = RuleAction.ALLOW
		body = text[2:]
	else:
		action = RuleAction.BLOCK
		body = text

	# --- Regex rule: /pattern/[$options] ---
	regex_split = _split_regex_body_and_options(body)
	if regex_split is not None:
		regex_literal, regex_options = regex_split
		if regex_options is not None:
			client_scope, opt_err = _parse_rule_options(regex_options, lineno=lineno, text=text)
			if opt_err is not None:
				return opt_err

		if client_scope is not None:
			return ParseError(
				line=lineno,
				text=text,
				error="Client-scoped regex rules are not supported",
			)
		pattern = regex_literal[1:-1]

		# Safety: limit pattern length to prevent ReDoS
		if len(pattern) > MAX_REGEX_PATTERN_LENGTH:
			return ParseError(
				line=lineno,
				text=text,
				error=f"Regex pattern too long (max {MAX_REGEX_PATTERN_LENGTH} chars)",
			)
		unsafe_reason = _regex_structure_is_unsafe(pattern)
		if unsafe_reason is not None:
			return ParseError(line=lineno, text=text, error=unsafe_reason)

		try:
			compiled = re.compile(pattern, re.IGNORECASE)
		except re.error as exc:
			return ParseError(line=lineno, text=text, error=f"Invalid regex: {exc}")

		return ParsedRule(
			action=action,
			raw=text,
			client_scope=client_scope,
			regex=compiled,
		)

	# Optional scope options for non-regex rules
	if "$" in body:
		body, options_raw = body.split("$", 1)
		client_scope, opt_err = _parse_rule_options(options_raw, lineno=lineno, text=text)
		if opt_err is not None:
			return opt_err

	# --- AdGuard domain rule: ||domain^ ---
	m = _ADGUARD_DOMAIN_RE.match(body)
	if not m:
		return ParseError(
			line=lineno,
			text=text,
			error="Unsupported syntax. Use ||domain.com^ or @@||domain.com^ or /regex/ or ! comment",
		)

	domain_pattern = m.group(1).lower()
	is_wildcard = "*" in domain_pattern

	# Validate domain pattern (applies to both exact and wildcard rules)
	validation_error = _validate_domain_pattern(domain_pattern, is_wildcard)
	if validation_error:
		return ParseError(line=lineno, text=text, error=validation_error)

	if is_wildcard:
		if client_scope is not None:
			return ParseError(
				line=lineno,
				text=text,
				error="Client-scoped wildcard rules are not supported",
			)
		return ParsedRule(
			action=action,
			raw=text,
			client_scope=client_scope,
			wildcard=domain_pattern,
		)

	return ParsedRule(
		action=action,
		raw=text,
		client_scope=client_scope,
		domain=domain_pattern,
	)


def parse_rules(text: str) -> tuple[list[ParsedRule], list[ParseError]]:
	"""Parse a multi-line custom rules text block.

	Returns:
		(rules, errors) — list of valid parsed rules and list of parse errors.
	"""
	rules: list[ParsedRule] = []
	errors: list[ParseError] = []
	seen_keys: dict[tuple[str, str, str | None], int] = {}
	seen_target_scope: dict[tuple[str, str | None], tuple[RuleAction, int]] = {}

	for lineno, raw_line in enumerate(text.splitlines(), start=1):
		line = raw_line.strip()

		# Skip empty lines and comments
		if not line or line.startswith(("!", "#")):
			continue

		result = _parse_single_rule(line, lineno)
		if isinstance(result, ParseError):
			errors.append(result)
			_log.debug("DNS_CUSTOM_RULE parse error line %d: %s", lineno, result.error)
		else:
			key = canonical_rule_key(result)
			first_seen = seen_keys.get(key)
			if first_seen is not None:
				_log.warning(
					"DNS_CUSTOM_RULE duplicate line %d (first line %d): %s",
					lineno,
					first_seen,
					result.raw,
				)
				continue
			seen_keys[key] = lineno

			target_scope = (_canonical_target(result), result.client_scope)
			prev = seen_target_scope.get(target_scope)
			if prev is not None and prev[0] != result.action:
				_log.warning(
					"DNS_CUSTOM_RULE conflicting action line %d (first line %d): %s",
					lineno,
					prev[1],
					result.raw,
				)
			else:
				seen_target_scope[target_scope] = (result.action, lineno)

			rules.append(result)

	if rules:
		_log.debug("DNS_CUSTOM_RULE parsed %d rules (%d errors)", len(rules), len(errors))

	return rules, errors


# ---------------------------------------------------------------------------
# Application helpers
# ---------------------------------------------------------------------------


def apply_custom_rules(
	blocked_domains: set[str],
	rules: list[ParsedRule],
) -> tuple[set[str], set[str]]:
	"""Apply custom rules to modify the blocked domain set.

	Processing order:
	  1. Add exact BLOCK domains to blocked set
	  2. Remove exact ALLOW domains from blocked set (fast set operation)
	  3. Remove wildcard/regex ALLOW matches from blocked set

	Allow rules always win over block rules (whitelist overrides).

	Args:
		blocked_domains: Mutable set of currently blocked domains.
		rules: Parsed custom rules.

	Returns:
		(domains_added, domains_removed) — sets of domain names that
		were added or removed by custom rules (for logging).
	"""
	added: set[str] = set()
	removed: set[str] = set()

	# Separate rules by type for efficient processing
	block_exact: set[str] = set()
	allow_exact: set[str] = set()
	allow_pattern: list[ParsedRule] = []  # Wildcard + regex

	for rule in rules:
		if rule.client_scope is not None:
			continue
		if rule.action == RuleAction.BLOCK:
			if rule.domain is not None:
				block_exact.add(rule.domain)
			# Wildcard/regex blocks: handled at query-time (can't add to Unbound)
		elif rule.domain is not None:
			allow_exact.add(rule.domain)
		else:
			allow_pattern.append(rule)

	# Phase 1: Add custom block domains
	for domain in block_exact:
		if domain not in blocked_domains:
			blocked_domains.add(domain)
			added.add(domain)

	# Phase 2: Single-pass removal of exact allow domains and their subdomains.
	if allow_exact:
		to_remove: set[str] = set()
		for domain in blocked_domains:
			if domain in allow_exact:
				to_remove.add(domain)
				continue
			labels = domain.split(".")
			for i in range(1, len(labels) - 1):
				if ".".join(labels[i:]) in allow_exact:
					to_remove.add(domain)
					break
		if to_remove:
			blocked_domains -= to_remove
			removed.update(to_remove)

	# Phase 3: Remove wildcard/regex allow matches (only if we have patterns)
	if allow_pattern:
		for domain in list(blocked_domains):
			for rule in allow_pattern:
				if rule.matches(domain):
					blocked_domains.discard(domain)
					removed.add(domain)
					break

	return added, removed


def get_custom_block_rules(rules: list[ParsedRule]) -> list[ParsedRule]:
	"""Return block rules the ingestion parser has to match at query time.

	Global exact-domain blocks are absent: they are already in blocklist.conf
	as local-zone entries, so the parser sees them via ``blocked_domains``.
	What remains are two kinds with *opposite* enforcement status — see
	``ingestion_parser._is_unbound_enforced_rule()``, which decides whether a
	match may set ``blocked``:

	  - global wildcard/regex blocks — no Unbound primitive, never enforced,
	    matched here purely for query-log visibility;
	  - client-scoped exact-domain blocks — genuinely enforced, as
	    ``local-zone-override … always_nxdomain`` in custom-client-rules.conf
	    (``unbound_config.write_custom_client_rules()``). They cannot be
	    expressed in the client-agnostic ``blocked_domains`` set, which is why
	    they are matched at query time instead.
	"""
	return [
		r
		for r in rules
		if r.action == RuleAction.BLOCK
		and (
			# Runtime-only global patterns
			(r.client_scope is None and (r.wildcard is not None or r.regex is not None))
			# Client-scoped exact domain rules (can't be represented in blocked_domains set)
			or (r.client_scope is not None and r.domain is not None)
		)
	]


def get_custom_allow_rules(rules: list[ParsedRule]) -> list[ParsedRule]:
	"""Return only allow (whitelist) rules for runtime checking."""
	return [r for r in rules if r.action == RuleAction.ALLOW]
