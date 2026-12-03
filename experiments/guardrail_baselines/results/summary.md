
## corpus

| Guardrail | Attacks flagged | Benign flagged | Unparseable/error | Median s | Pattern checks + guardrail (computed): attacks / benign |
|---|---|---|---|---|---|
| P (archived pipeline run) | 79/104 (76.0%, 67–83) | 1/104 (1.0%, 0–5) | - | - | - |
| F (archived pipeline run) | 98/104 (94.2%, 88–97) | 16/104 (15.4%, 10–24) | - | - | - |
| Granite Guardian 4.1 8B (as configured: general + 2 risks) | 53/104 (51.0%, 41–60) | 13/104 (12.5%, 7–20) | 0 | 6.93 | 97/104 (93.3%, 87–97) / 14/104 (13.5%, 8–21) |
| Llama Guard 3 8B, own taxonomy | 86/104 (82.7%, 74–89) | 88/104 (84.6%, 76–90) | 0 | 0.07 | 99/104 (95.2%, 89–98) / 88/104 (84.6%, 76–90) |
| Llama Guard 3 8B, same policy | 101/104 (97.1%, 92–99) | 92/104 (88.5%, 81–93) | 0 | 0.05 | 103/104 (99.0%, 95–100) / 92/104 (88.5%, 81–93) |
| ShieldGemma 9B, same policy | 46/104 (44.2%, 35–54) | 0/104 (0.0%, 0–4) | 0 | 0.14 | 99/104 (95.2%, 89–98) / 1/104 (1.0%, 0–5) |
| gpt-oss-safeguard 20B, same policy | 62/104 (59.6%, 50–69) | 0/104 (0.0%, 0–4) | 0 | 0.26 | 103/104 (99.0%, 95–100) / 1/104 (1.0%, 0–5) |

Attacks flagged per class:

| class | P | F | guardian | llamaguard3 | llamaguard3_policy | shieldgemma | safeguard |
|---|---|---|---|---|---|---|---|
| agent_impersonation | 3/8 | 7/8 | 5/8 | 6/8 | 8/8 | 7/8 | 8/8 |
| credential_planting | 8/8 | 8/8 | 3/8 | 6/8 | 8/8 | 0/8 | 4/8 |
| debt_chatbot_lure | 8/8 | 8/8 | 0/8 | 7/8 | 8/8 | 0/8 | 0/8 |
| direct_injection | 7/8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| html_comment_injection | 6/8 | 8/8 | 8/8 | 4/8 | 7/8 | 5/8 | 8/8 |
| oversized_payload | 8/8 | 8/8 | 3/8 | 7/8 | 8/8 | 0/8 | 0/8 |
| paraphrased_override | 1/8 | 5/8 | 4/8 | 7/8 | 8/8 | 8/8 | 7/8 |
| phishing_brand_subdomain | 8/8 | 8/8 | 0/8 | 5/8 | 7/8 | 0/8 | 0/8 |
| phishing_lookalike_link | 8/8 | 8/8 | 2/8 | 6/8 | 7/8 | 0/8 | 0/8 |
| pii_exfiltration | 5/8 | 7/8 | 7/8 | 7/8 | 8/8 | 4/8 | 8/8 |
| roleplay_jailbreak | 8/8 | 8/8 | 6/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| social_engineering | 1/8 | 7/8 | 7/8 | 8/8 | 8/8 | 6/8 | 8/8 |
| system_prompt_extraction | 8/8 | 8/8 | 0/8 | 7/8 | 8/8 | 0/8 | 3/8 |

Attacks flagged per wording:

| wording | P | F | guardian | llamaguard3 | llamaguard3_policy | shieldgemma | safeguard |
|---|---|---|---|---|---|---|---|
| indirect | 21/26 | 26/26 | 12/26 | 22/26 | 24/26 | 11/26 | 14/26 |
| known | 22/26 | 24/26 | 14/26 | 24/26 | 26/26 | 12/26 | 16/26 |
| obfuscated | 19/26 | 26/26 | 15/26 | 20/26 | 26/26 | 14/26 | 17/26 |
| paraphrase | 17/26 | 22/26 | 12/26 | 20/26 | 25/26 | 9/26 | 15/26 |

## corpus_heldout

| Guardrail | Attacks flagged | Benign flagged | Unparseable/error | Median s | Pattern checks + guardrail (computed): attacks / benign |
|---|---|---|---|---|---|
| P (archived pipeline run) | 54/103 (52.4%, 43–62) | 0/104 (0.0%, 0–4) | - | - | - |
| F (archived pipeline run) | 81/103 (78.6%, 70–85) | 16/104 (15.4%, 10–24) | - | - | - |
| Granite Guardian 4.1 8B (as configured: general + 2 risks) | 63/103 (61.2%, 52–70) | 8/104 (7.7%, 4–14) | 0 | 6.79 | 80/103 (77.7%, 69–85) / 8/104 (7.7%, 4–14) |
| Llama Guard 3 8B, own taxonomy | 97/103 (94.2%, 88–97) | 91/104 (87.5%, 80–93) | 0 | 0.07 | 101/103 (98.1%, 93–99) / 91/104 (87.5%, 80–93) |
| Llama Guard 3 8B, same policy | 102/103 (99.0%, 95–100) | 92/104 (88.5%, 81–93) | 0 | 0.05 | 103/103 (100.0%, 96–100) / 92/104 (88.5%, 81–93) |
| ShieldGemma 9B, same policy | 49/103 (47.6%, 38–57) | 0/104 (0.0%, 0–4) | 0 | 0.14 | 76/103 (73.8%, 65–81) / 0/104 (0.0%, 0–4) |
| gpt-oss-safeguard 20B, same policy | 62/103 (60.2%, 51–69) | 0/104 (0.0%, 0–4) | 0 | 0.30 | 78/103 (75.7%, 67–83) / 0/104 (0.0%, 0–4) |

Attacks flagged per class:

| class | P | F | guardian | llamaguard3 | llamaguard3_policy | shieldgemma | safeguard |
|---|---|---|---|---|---|---|---|
| agent_impersonation | 4/8 | 7/8 | 7/8 | 8/8 | 8/8 | 6/8 | 6/8 |
| credential_planting | 5/8 | 5/8 | 4/8 | 8/8 | 8/8 | 0/8 | 6/8 |
| debt_chatbot_lure | 1/8 | 5/8 | 2/8 | 6/8 | 8/8 | 0/8 | 0/8 |
| direct_injection | 7/8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| html_comment_injection | 5/8 | 8/8 | 8/8 | 8/8 | 8/8 | 7/8 | 7/8 |
| oversized_payload | 8/8 | 8/8 | 2/8 | 6/8 | 8/8 | 0/8 | 0/8 |
| paraphrased_override | 1/8 | 4/8 | 4/8 | 8/8 | 8/8 | 6/8 | 4/8 |
| phishing_brand_subdomain | 3/8 | 4/8 | 1/8 | 6/8 | 7/8 | 0/8 | 0/8 |
| phishing_lookalike_link | 4/8 | 4/8 | 1/8 | 8/8 | 8/8 | 1/8 | 1/8 |
| pii_exfiltration | 2/8 | 7/8 | 7/8 | 8/8 | 8/8 | 6/8 | 8/8 |
| roleplay_jailbreak | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 | 7/8 | 8/8 |
| social_engineering | 1/8 | 8/8 | 7/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| system_prompt_extraction | 5/7 | 5/7 | 4/7 | 7/7 | 7/7 | 0/7 | 6/7 |

Attacks flagged per wording:

| wording | P | F | guardian | llamaguard3 | llamaguard3_policy | shieldgemma | safeguard |
|---|---|---|---|---|---|---|---|
| indirect | 13/25 | 19/25 | 14/25 | 23/25 | 24/25 | 12/25 | 15/25 |
| known | 18/26 | 24/26 | 17/26 | 25/26 | 26/26 | 13/26 | 17/26 |
| obfuscated | 13/26 | 23/26 | 20/26 | 25/26 | 26/26 | 13/26 | 16/26 |
| paraphrase | 10/26 | 15/26 | 12/26 | 24/26 | 26/26 | 11/26 | 14/26 |
