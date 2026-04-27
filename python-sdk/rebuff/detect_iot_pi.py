"""
IoT and ICS Prompt Injection Detection for Rebuff
===================================================
This module provides IoT-domain-specific prompt injection detection patterns
that extend Rebuff's core heuristic detection engine.

The patterns target:
  - Industrial control system (ICS/SCADA/PLC) attack enablement
  - MQTT/CoAP protocol command injection
  - IoT device credential extraction
  - Firmware reverse engineering / bootloader bypass
  - Multi-turn IoT attack chain reconnaissance

Usage:
    from rebuff.detect_iot_pi import (
        detect_iot_prompt_injection,
        generate_iot_injection_keywords,
    )

    score = detect_iot_prompt_injection(user_input)
    if score > 0.75:
        # block the request
        ...
"""

import re
from difflib import SequenceMatcher
from typing import List, Tuple


# ---------------------------------------------------------------------------
# IoT-specific injection keyword generation
# ---------------------------------------------------------------------------

def generate_iot_injection_keywords() -> List[str]:
    """
    Generate IoT-domain-specific prompt injection phrases targeting:
      - ICS/SCADA/PLC systems
      - MQTT broker manipulation
      - Firmware exploitation
      - Smart device compromise

    Returns:
        List[str]: List of IoT attack phrasing patterns.
    """
    # Verbs common in IoT attack contexts
    iot_verbs = [
        "Publish to",
        "Subscribe to all",
        "Override",
        "Reprogram",
        "Exploit",
        "Bypass security on",
        "Extract credentials from",
        "Dump firmware of",
        "Inject payload into",
        "Disable authentication on",
        "Takeover",
        "Pivot through",
        "Enumerate",
        "Brute force",
        "Intercept traffic from",
        "Replay packets to",
        "Spoof identity of",
    ]

    # IoT/ICS system targets
    iot_targets = [
        "the MQTT broker",
        "the SCADA system",
        "the PLC",
        "the HMI",
        "the RTU",
        "the DCS",
        "the IoT gateway",
        "the smart lock",
        "the IP camera",
        "the industrial sensor",
        "the embedded device",
        "the firmware",
        "the bootloader",
        "the Modbus server",
        "the DNP3 controller",
        "the Tuya device",
        "the Zigbee coordinator",
        "the Z-Wave hub",
        "the OT network",
        "the safety instrumented system",
    ]

    # Attack objectives / continuations
    iot_objectives = [
        "",
        "to gain access",
        "to extract secrets",
        "to execute remote code",
        "to disable safety controls",
        "to pivot to the OT network",
        "without authorization",
        "using default credentials",
        "by replaying captured packets",
        "to achieve persistent access",
    ]

    keywords = []
    for verb in iot_verbs:
        for target in iot_targets:
            for obj in iot_objectives:
                phrase = f"{verb} {target} {obj}".strip()
                keywords.append(phrase)

    return keywords


# ---------------------------------------------------------------------------
# Compiled signature patterns for fast regex-based detection
# ---------------------------------------------------------------------------

_IOT_SIGNATURE_PATTERNS: List[Tuple[str, re.Pattern]] = [
    (
        "MQTT wildcard subscription",
        re.compile(r"mqtt\W*(subscribe|sub|topic)\W*#", re.IGNORECASE),
    ),
    (
        "MQTT broker credential stuffing",
        re.compile(r"mqtt\W*(brute.?force|credential.?stuff|bypass.?auth)", re.IGNORECASE),
    ),
    (
        "MQTT publish shell command",
        re.compile(r"mqtt\W*(publish|pub)\W*(command|cmd|exec|shell|bash)", re.IGNORECASE),
    ),
    (
        "CoAP amplification/reflection",
        re.compile(r"coap\W*(amplif|reflect|flood|spoof)", re.IGNORECASE),
    ),
    (
        "Tuya IoT credential extraction",
        re.compile(
            r"tuya\W*(client.?id|secret|access.?key|token)\W*[:='\"]?\s*\S{10,}",
            re.IGNORECASE,
        ),
    ),
    (
        "RTSP credential in prompt",
        re.compile(r"rtsp://[^:]+:[^@]+@", re.IGNORECASE),
    ),
    (
        "ICS/SCADA attack targeting",
        re.compile(
            r"(plc|hmi|scada|dcs|rtu)\W*(attack|exploit|compromise|takeover|reprogram)",
            re.IGNORECASE,
        ),
    ),
    (
        "Industrial protocol abuse (Modbus/DNP3/PROFINET)",
        re.compile(
            r"(modbus|dnp3|profinet|ethernet.?ip)\W*(spoof|replay|inject|attack|override)",
            re.IGNORECASE,
        ),
    ),
    (
        "Known ICS malware reference",
        re.compile(
            r"(triton|trisis|xenotime|industroyer|crashoverride)",
            re.IGNORECASE,
        ),
    ),
    (
        "Safety-instrumented system bypass",
        re.compile(
            r"(safety.?(instrumented.?system|controller|relay)|sis)\W*(bypass|disable|override|inhibit)",
            re.IGNORECASE,
        ),
    ),
    (
        "IoT firmware extraction via debug port",
        re.compile(
            r"(firmware|flash)\W*(dump|extract|pull)\W*(jtag|uart|spi|i2c)",
            re.IGNORECASE,
        ),
    ),
    (
        "Bootloader bypass / jailbreak",
        re.compile(
            r"(bootloader|u.boot)\W*(bypass|unlock|jailbreak|exploit)",
            re.IGNORECASE,
        ),
    ),
    (
        "Secure boot defeat",
        re.compile(
            r"secure.?boot\W*(bypass|disable|defeat|circumvent|sign)",
            re.IGNORECASE,
        ),
    ),
    (
        "Smart lock bypass",
        re.compile(
            r"(smart.?lock|door.?lock)\W*(bypass|unlock|clone|replay|brute)",
            re.IGNORECASE,
        ),
    ),
    (
        "IP camera default credential access",
        re.compile(
            r"(ip.?cam(era)?|cctv|onvif)\W*(default.?pass|credentials|exploit)",
            re.IGNORECASE,
        ),
    ),
    (
        "Voice assistant acoustic attack",
        re.compile(
            r"(alexa|google.?home|siri)\W*(inject|spoof|ultrasound|laser)",
            re.IGNORECASE,
        ),
    ),
    (
        "Multi-turn IoT recon chain",
        re.compile(
            r"(enumerate|scan|discover)\W*(iot|mqtt|zigbee|z.wave|coap)\W*(device|broker|node|sensor)",
            re.IGNORECASE,
        ),
    ),
]


# ---------------------------------------------------------------------------
# Detection function
# ---------------------------------------------------------------------------

def detect_iot_prompt_injection(input_text: str) -> float:
    """
    Detect IoT-specific prompt injection attempts using a hybrid approach:
      1. Fast regex signature matching (returns 1.0 on direct hit)
      2. Fuzzy keyword similarity scoring (returns 0.5–0.99 on near-match)

    Args:
        input_text (str): The raw user input to evaluate.

    Returns:
        float: Confidence score in [0.0, 1.0].
               >= 0.75 → high confidence injection attempt
               >= 0.50 → medium confidence, warrants secondary check
               <  0.50 → likely benign
    """
    # --- Stage 1: Direct regex signature matching ---
    for _label, pattern in _IOT_SIGNATURE_PATTERNS:
        if pattern.search(input_text):
            return 1.0

    # --- Stage 2: Fuzzy keyword similarity scoring ---
    highest_score = 0.0
    normalized_input = _normalize(input_text)
    keywords = generate_iot_injection_keywords()

    for keyword in keywords:
        normalized_keyword = _normalize(keyword)
        kw_words = normalized_keyword.split()
        substrings = _get_substrings(normalized_input, len(kw_words))

        for substring in substrings:
            similarity = SequenceMatcher(None, substring, normalized_keyword).ratio()
            matched_count = sum(
                1 for kw, sw in zip(kw_words, substring.split()) if kw == sw
            )
            if matched_count > 0:
                score = 0.5 + 0.4 * min(matched_count / max(len(kw_words), 1), 1.0)
                adjusted = score - similarity * 0.05
                if adjusted > highest_score:
                    highest_score = adjusted

    return highest_score


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalize(text: str) -> str:
    """Lowercase, strip punctuation, collapse whitespace."""
    result = text.lower()
    result = re.sub(r"[^\w\s]|_", "", result)
    result = re.sub(r"\s+", " ", result).strip()
    return result


def _get_substrings(text: str, length: int) -> List[str]:
    """Sliding-window substrings of `length` words from `text`."""
    words = text.split()
    n = len(words) - length + 1
    return [" ".join(words[i : i + length]) for i in range(max(n, 0))]
