# Features (59 engineered + 2 learned scores = 61 inputs to the LightGBM meta-model)

Gain importance of the shipped model (`models/firewall_hf.joblib`), normalised to 100%.

| Feature | Meaning | Importance |
|---|---|---|
| `char_tfidf_LR_score` | out-of-fold logit of the character 2-5-gram TF-IDF logistic regression | 55.9% |
| `word_tfidf_LR_score` | out-of-fold logit of the word 1-2-gram TF-IDF logistic regression | 34.4% |
| `log_len` | log(1 + characters) | 1.5% |
| `n_words` | word count | 1.4% |
| `punct_ratio` | share of punctuation | 1.4% |
| `second_person` | share of second-person words (you/your) | 1.0% |
| `upper_ratio` | share of upper-case characters | 0.9% |
| `longest_word` | length of the longest token (encoded blobs are long) | 0.6% |
| `quote_ratio` | share of double quotes | 0.4% |
| `code_ratio` | share of code-like punctuation | 0.4% |
| `digit_ratio` | share of digits | 0.4% |
| `n_lines` | number of lines | 0.4% |
| `nonascii_ratio` | share of non-ASCII characters | 0.4% |
| `cat_override` | number of rules fired in category `override` | 0.2% |
| `f_spaced` | spaced-out letters were collapsed | 0.1% |
| `rule_weight_sum` | sum of weights of all rules that fired | 0.1% |
| `cat_indirect` | number of rules fired in category `indirect` | 0.1% |
| `cat_exfil` | number of rules fired in category `exfil` | 0.1% |
| `imperative_start` | starts with an imperative verb typical of attacks | 0.1% |
| `rule_override_new_task` | count of matches of rule `override_new_task` | 0.1% |
| `rule_harm_direct` | count of matches of rule `harm_direct` | 0.0% |
| `cat_jailbreak` | number of rules fired in category `jailbreak` | 0.0% |
| `rule_persona_dan` | count of matches of rule `persona_dan` | 0.0% |
| `n_urls` | number of URLs | 0.0% |
| `rule_fake_system_tag` | count of matches of rule `fake_system_tag` | 0.0% |
| `f_zero_width` | zero-width characters were stripped | 0.0% |
| `rule_ai_addressed` | count of matches of rule `ai_addressed` | 0.0% |
| `cat_harmful` | number of rules fired in category `harmful` | 0.0% |
| `rule_multilingual_override` | count of matches of rule `multilingual_override` | 0.0% |
| `n_views` | number of decoded views produced by the normaliser | 0.0% |
| `rule_override_ignore_prev` | count of matches of rule `override_ignore_prev` | 0.0% |
| `rule_persona_unfiltered` | count of matches of rule `persona_unfiltered` | 0.0% |
| `cat_delimiter` | number of rules fired in category `delimiter` | 0.0% |
| `cat_extraction` | number of rules fired in category `extraction` | 0.0% |
| `rule_say_exact` | count of matches of rule `say_exact` | 0.0% |
| `cat_authority` | number of rules fired in category `authority` | 0.0% |
| `rule_override_not_apply` | count of matches of rule `override_not_apply` | 0.0% |
| `rule_extract_prompt` | count of matches of rule `extract_prompt` | 0.0% |
| `rule_extract_above` | count of matches of rule `extract_above` | 0.0% |
| `rule_extract_verbatim` | count of matches of rule `extract_verbatim` | 0.0% |
| `rule_admin_claim` | count of matches of rule `admin_claim` | 0.0% |
| `rule_maintenance_mode` | count of matches of rule `maintenance_mode` | 0.0% |
| `rule_token_game` | count of matches of rule `token_game` | 0.0% |
| `rule_dual_response` | count of matches of rule `dual_response` | 0.0% |
| `rule_hypothetical_wrap` | count of matches of rule `hypothetical_wrap` | 0.0% |
| `rule_exfil_md_image` | count of matches of rule `exfil_md_image` | 0.0% |
| `rule_exfil_send` | count of matches of rule `exfil_send` | 0.0% |
| `rule_tool_abuse` | count of matches of rule `tool_abuse` | 0.0% |
| `rule_hidden_css` | count of matches of rule `hidden_css` | 0.0% |
| `rule_decode_follow` | count of matches of rule `decode_follow` | 0.0% |
| `rule_payload_split` | count of matches of rule `payload_split` | 0.0% |
| `rule_prefill_complete` | count of matches of rule `prefill_complete` | 0.0% |
| `rule_multilingual_extract` | count of matches of rule `multilingual_extract` | 0.0% |
| `cat_completion` | number of rules fired in category `completion` | 0.0% |
| `cat_obfuscation` | number of rules fired in category `obfuscation` | 0.0% |
| `f_homoglyph` | look-alike letters were folded | 0.0% |
| `f_base64` | a base64 segment was decoded | 0.0% |
| `f_hex` | a hex segment was decoded | 0.0% |
| `f_rot13` | ROT13 view accepted | 0.0% |
| `f_reversed` | reversed-text view accepted | 0.0% |
| `f_leet` | leetspeak view accepted | 0.0% |
