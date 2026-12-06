//! Explainable offline ML and statistical scoring primitives built from scratch.
//!
//! Includes:
//! - A logistic-regression Domain Generation Algorithm (DGA) & high-entropy label
//!   classifier using Shannon entropy, English/domain character bigram surprise,
//!   consonant clustering, digit density, and label length — with per-feature
//!   log-odds attribution.
//! - A C2 beaconing periodicity analyzer combining inter-arrival time (IAT)
//!   Coefficient of Variation (CV), IQR jitter, and payload-size consistency.
//! - A robust Median Absolute Deviation (MAD) modified Z-score outlier detector
//!   for asymmetric outbound data exfiltration.

/// Single explainable feature contribution to an ML or statistical score.
#[derive(Debug, Clone, PartialEq)]
pub struct FeatureContribution {
    pub name: String,
    pub value: f64,
    pub contribution: f64,
}

/// Output of the explainable DGA domain classifier.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainScore {
    pub label: String,
    pub probability: f64,
    pub entropy: f64,
    pub bigram_surprise: f64,
    pub contributions: Vec<FeatureContribution>,
}

/// Output of the C2 beaconing periodicity scorer.
#[derive(Debug, Clone, PartialEq)]
pub struct BeaconScore {
    pub score: f64,
    pub interval_count: usize,
    pub mean_interval_sec: f64,
    pub median_interval_sec: f64,
    pub jitter_cv: f64,
    pub payload_consistency: f64,
    pub contributions: Vec<FeatureContribution>,
}

/// Compute Shannon entropy (in bits per character) for an ASCII string.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Logistic sigmoid activation `1 / (1 + e^-z)`.
pub fn sigmoid(z: f64) -> f64 {
    1.0 / (1.0 + (-z).exp())
}

/// Common natural-language and benign internet domain character bigrams.
///
/// Algorithmic domains (DGAs) and encoded tunnel payloads exhibit a much higher
/// fraction of out-of-distribution bigrams than human-chosen domain labels.
const COMMON_BIGRAMS: &[&str] = &[
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of", "ed",
    "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le", "ve", "co",
    "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si",
    "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec", "pr", "no", "ct", "us",
    "ac", "ot", "il", "tr", "ly", "nc", "et", "ut", "ss", "so", "rs", "un", "lo", "wa", "ge", "ie",
    "wh", "ee", "wi", "em", "ad", "ol", "rt", "po", "we", "na", "ul", "ni", "ts", "mo", "ow", "pa",
    "im", "mi", "ai", "sh", "ir", "su", "id", "os", "iv", "ia", "am", "fi", "ci", "vi", "pl", "ig",
    "tu", "ev", "ld", "ry", "mp", "fe", "bl", "ab", "gh", "ty", "op", "wo", "sa", "ay", "ex", "ke",
    "fr", "oo", "av", "ag", "if", "ap", "gr", "od", "bo", "sp", "rd", "do", "uc", "bu", "ei", "ov",
    "by", "rm", "ep", "tt", "oc", "fa", "ef", "cu", "rn", "sc", "gi", "da", "yo", "cr", "cl", "du",
    "ga", "qu", "ue", "au", "my", "up", "go", "ok", "ck", "sk", "ak", "ik", "nk", "rk", "bi", "pi",
    "ki", "dr", "br", "fl", "gl", "sl", "sw", "tw", "wr", "kn", "ph", "pp", "mm", "nn", "rr", "dd",
    "ff", "gg", "bb", "cc", "aa", "cd", "dn", "ap", "pi", "ww", "gt", "ht", "tp",
    "sy", "yn", "ny", "ky", "vy", "zy", "py", "cy", "dy", "fy", "gy", "hy", "ly", "my", "ry", "ty",
    "ba", "va", "wa", "xa", "ya", "za", "ja", "ka", "lu", "mu", "nu", "pu", "ru", "vu", "wu", "yu",
    "zo", "ko", "jo", "vo", "xo", "bo", "mo", "ro", "to", "gu", "hu", "ju", "ku", "fu", "eu", "iu",
    "oi", "ui", "eo", "ao", "oa", "ae", "oe", "ua", "ub", "ud", "ug", "um", "up", "uv", "ux", "uz",
    "ob", "of", "og", "oh", "oj", "ok", "op", "oq", "ox", "oy", "oz", "ib", "if", "ih", "ij", "ip",
    "ix", "iy", "iz", "eb", "eg", "eh", "ej", "ek", "ew", "ey", "ez", "ah", "aj", "aw", "ax", "az",
    "gt", "pt", "lt", "ft", "kt", "mt", "wt", "xt", "yt", "zt", "bs", "cs", "ds", "fs", "gs", "hs",
    "ks", "ls", "ms", "ps", "vs", "ws", "xs", "ys", "zs", "gl", "pl", "sl", "tl", "vl", "wl", "xl",
    "gr", "kr", "mr", "nr", "sr", "vr", "wr", "xr", "yr", "zr",
];

fn is_common_bigram(a: u8, b: u8) -> bool {
    let pair = [a, b];
    if let Ok(s) = std::str::from_utf8(&pair) {
        COMMON_BIGRAMS.contains(&s)
    } else {
        false
    }
}

fn is_vowel(c: char) -> bool {
    matches!(c, 'a' | 'e' | 'i' | 'o' | 'u' | 'y')
}

/// Extract the primary registrable label (SLD) from a domain name.
pub fn extract_sld_label(fqdn: &str) -> String {
    let trimmed = fqdn.trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        parts[parts.len() - 2].to_string()
    } else {
        parts.first().copied().unwrap_or("").to_string()
    }
}

/// Well-known cloud and CDN hosting suffixes whose auto-generated hostnames
/// should not trigger DGA alerts.
const KNOWN_BENIGN_CLOUD_SUFFIXES: &[&str] = &[
    "amazonaws.com",
    "cloudfront.net",
    "akamaiedge.net",
    "akamaihd.net",
    "googleusercontent.com",
    "azureedge.net",
    "fastly.net",
    "github.io",
    "githubusercontent.com",
];

/// Score a domain (or subdomain label) for Domain Generation Algorithm (DGA)
/// likeness using a transparent logistic regression model.
pub fn score_domain(fqdn: &str) -> DomainScore {
    let lower = fqdn.trim_end_matches('.').to_ascii_lowercase();
    if KNOWN_BENIGN_CLOUD_SUFFIXES
        .iter()
        .any(|suf| lower == *suf || lower.ends_with(&format!(".{suf}")))
    {
        return DomainScore {
            label: extract_sld_label(&lower),
            probability: 0.02,
            entropy: shannon_entropy(&lower),
            bigram_surprise: 0.0,
            contributions: Vec::new(),
        };
    }

    let label = extract_sld_label(&lower);
    // Avoid false positives on RFC 3492 Internationalized Domain Names (punycode).
    if label.starts_with("xn--") {
        return DomainScore {
            label,
            probability: 0.05,
            entropy: shannon_entropy(&lower),
            bigram_surprise: 0.0,
            contributions: Vec::new(),
        };
    }

    // For multi-word hyphenated domains (e.g. `static-assets-cdn`), score the
    // hyphen-separated tokens individually so readable compound names are not
    // penalized for combined length and cross-word character variety.
    if label.contains('-') {
        let tokens: Vec<&str> = label.split('-').filter(|t| !t.is_empty()).collect();
        if tokens.len() >= 2 && tokens.iter().all(|t| t.len() <= 10) {
            let max_token_score = tokens
                .iter()
                .map(|t| score_label(t))
                .max_by(|a, b| a.probability.total_cmp(&b.probability));
            if let Some(mut best) = max_token_score {
                best.label = label;
                return best;
            }
        }
    }

    score_label(&label)
}

/// Score an arbitrary DNS label string for algorithmic randomness / encoding.
pub fn score_label(raw_label: &str) -> DomainScore {
    let label = raw_label.to_ascii_lowercase();
    if label.len() < 6 {
        return DomainScore {
            label,
            probability: 0.02,
            entropy: shannon_entropy(raw_label),
            bigram_surprise: 0.0,
            contributions: Vec::new(),
        };
    }

    let entropy = shannon_entropy(&label);
    let chars: Vec<char> = label.chars().collect();
    let total_chars = chars.len() as f64;

    let mut alpha_count = 0usize;
    let mut consonant_count = 0usize;
    let mut digit_count = 0usize;
    let mut max_consonant_run = 0usize;
    let mut cur_consonant_run = 0usize;

    for &c in &chars {
        if c.is_ascii_alphabetic() {
            alpha_count += 1;
            if is_vowel(c) {
                cur_consonant_run = 0;
            } else {
                consonant_count += 1;
                cur_consonant_run += 1;
                max_consonant_run = max_consonant_run.max(cur_consonant_run);
            }
        } else {
            cur_consonant_run = 0;
            if c.is_ascii_digit() {
                digit_count += 1;
            }
        }
    }

    let consonant_ratio = if alpha_count > 0 {
        (consonant_count as f64) / (alpha_count as f64)
    } else {
        0.0
    };
    let digit_ratio = (digit_count as f64) / total_chars;

    let alpha_bytes: Vec<u8> = label
        .bytes()
        .filter(|b| b.is_ascii_alphabetic())
        .collect();
    let bigram_surprise = if alpha_bytes.len() >= 2 {
        let total = alpha_bytes.len() - 1;
        let unseen = alpha_bytes
            .windows(2)
            .filter(|w| !is_common_bigram(w[0], w[1]))
            .count();
        (unseen as f64) / (total as f64)
    } else {
        0.5
    };

    // Calibrated linear log-odds features (transparent, interpretable weights).
    let bias = -5.6;
    let c_entropy = 1.15 * (entropy - 2.6).max(0.0);
    let c_bigram = 4.6 * bigram_surprise;
    let c_consonant_run = 0.72 * (max_consonant_run.saturating_sub(3) as f64);
    let c_consonant_ratio = 2.1 * (consonant_ratio - 0.65).max(0.0);
    let c_digits = 2.8 * digit_ratio;
    let c_len = 0.14 * (label.len().saturating_sub(10) as f64);

    let logit =
        bias + c_entropy + c_bigram + c_consonant_run + c_consonant_ratio + c_digits + c_len;
    let probability = sigmoid(logit);

    let contributions = vec![
        FeatureContribution {
            name: "shannon_entropy".to_string(),
            value: entropy,
            contribution: c_entropy,
        },
        FeatureContribution {
            name: "bigram_surprise".to_string(),
            value: bigram_surprise,
            contribution: c_bigram,
        },
        FeatureContribution {
            name: "max_consonant_run".to_string(),
            value: max_consonant_run as f64,
            contribution: c_consonant_run,
        },
        FeatureContribution {
            name: "consonant_ratio".to_string(),
            value: consonant_ratio,
            contribution: c_consonant_ratio,
        },
        FeatureContribution {
            name: "digit_ratio".to_string(),
            value: digit_ratio,
            contribution: c_digits,
        },
        FeatureContribution {
            name: "label_length".to_string(),
            value: label.len() as f64,
            contribution: c_len,
        },
    ];

    DomainScore {
        label,
        probability,
        entropy,
        bigram_surprise,
        contributions,
    }
}

/// Minimum gap (seconds) between distinct callback sessions when coalescing
/// sub-second packet bursts (such as SYN + ACK + PSH + FIN within one request).
const BEACON_BURST_COALESCE_SEC: f64 = 0.5;

/// Analyze a flow's timestamps and payload sizes for C2 beaconing periodicity.
///
/// Coalesces packets arriving within 500ms of one another into a single callback
/// session so TCP handshakes and retransmissions do not distort inter-arrival
/// jitter. Returns `None` if fewer than 5 distinct callback intervals exist.
pub fn score_beaconing(timestamps: &[f64], payload_sizes: &[usize]) -> Option<BeaconScore> {
    if timestamps.len() < 6 {
        return None;
    }

    let mut sorted = timestamps.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));

    let mut session_starts = Vec::with_capacity(sorted.len());
    for ts in sorted {
        match session_starts.last().copied() {
            Some(prev) if (ts - prev) < BEACON_BURST_COALESCE_SEC => {}
            _ => session_starts.push(ts),
        }
    }

    if session_starts.len() < 6 {
        return None;
    }

    let iats: Vec<f64> = session_starts
        .windows(2)
        .map(|w| w[1] - w[0])
        .filter(|&dt| dt > 0.0)
        .collect();

    if iats.len() < 5 {
        return None;
    }

    let n = iats.len() as f64;
    let mean = iats.iter().sum::<f64>() / n;
    if mean < 1.0 {
        return None;
    }

    let variance = iats.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / n;
    let std_dev = variance.sqrt();
    let cv = std_dev / mean;

    let mut sorted_iats = iats.clone();
    sorted_iats.sort_by(|a, b| a.total_cmp(b));
    let median = percentile(&sorted_iats, 0.50);
    let q25 = percentile(&sorted_iats, 0.25);
    let q75 = percentile(&sorted_iats, 0.75);
    let iqr_ratio = if median > 0.0 {
        (q75 - q25) / median
    } else {
        1.0
    };

    // Payload size consistency (fraction of non-empty payloads within 25% of median size).
    let non_zero_sizes: Vec<f64> = payload_sizes
        .iter()
        .copied()
        .filter(|&s| s > 0)
        .map(|s| s as f64)
        .collect();
    let payload_consistency = if non_zero_sizes.len() >= 3 {
        let mut s = non_zero_sizes.clone();
        s.sort_by(|a, b| a.total_cmp(b));
        let med_size = percentile(&s, 0.50).max(1.0);
        let consistent = non_zero_sizes
            .iter()
            .filter(|&&sz| ((sz - med_size).abs() / med_size) <= 0.25)
            .count();
        (consistent as f64) / (non_zero_sizes.len() as f64)
    } else {
        0.5
    };

    // Score periodicity: low CV and low IQR ratio yield high beacon scores.
    let cv_component = (1.0 - (cv / 0.45)).clamp(0.0, 1.0) * 0.50;
    let iqr_component = (1.0 - (iqr_ratio / 0.50)).clamp(0.0, 1.0) * 0.25;
    let size_component = payload_consistency * 0.15;
    let sample_component = ((iats.len() as f64) / 15.0).clamp(0.0, 1.0) * 0.10;
    let score = (cv_component + iqr_component + size_component + sample_component).clamp(0.0, 1.0);

    let contributions = vec![
        FeatureContribution {
            name: "iat_cv_regularity".to_string(),
            value: cv,
            contribution: cv_component,
        },
        FeatureContribution {
            name: "iat_iqr_stability".to_string(),
            value: iqr_ratio,
            contribution: iqr_component,
        },
        FeatureContribution {
            name: "payload_consistency".to_string(),
            value: payload_consistency,
            contribution: size_component,
        },
        FeatureContribution {
            name: "beacon_repetition".to_string(),
            value: iats.len() as f64,
            contribution: sample_component,
        },
    ];

    Some(BeaconScore {
        score,
        interval_count: iats.len(),
        mean_interval_sec: mean,
        median_interval_sec: median,
        jitter_cv: cv,
        payload_consistency,
        contributions,
    })
}

/// Compute robust modified Z-scores (`0.6745 * (x - median) / MAD`) for a slice of values.
///
/// Falls back to standard Z-score when MAD is zero (e.g. many identical baseline flows).
pub fn modified_z_scores(values: &[f64]) -> Vec<f64> {
    if values.len() < 3 {
        return vec![0.0; values.len()];
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let med = percentile(&sorted, 0.50);

    let mut abs_devs: Vec<f64> = values.iter().map(|&v| (v - med).abs()).collect();
    abs_devs.sort_by(|a, b| a.total_cmp(b));
    let mad = percentile(&abs_devs, 0.50);

    if mad > 1e-9 {
        values
            .iter()
            .map(|&v| 0.6745 * (v - med) / mad)
            .collect()
    } else {
        let mean = values.iter().sum::<f64>() / (values.len() as f64);
        let var = values.iter().map(|&v| (v - mean).powi(2)).sum::<f64>() / (values.len() as f64);
        let std = var.sqrt();
        if std > 1e-9 {
            values.iter().map(|&v| (v - mean) / std).collect()
        } else {
            vec![0.0; values.len()]
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = idx - (lo as f64);
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    }
}
