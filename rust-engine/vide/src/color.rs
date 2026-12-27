//! Perceptual brand-colour distance. See `vide/color_match.py` for why VIDE
//! compares palettes with CIE ΔE₂₀₀₀ rather than raw RGB.

type Triple = (f64, f64, f64);

/// D65, the sRGB reference white.
const WHITE: Triple = (95.047, 100.0, 108.883);
/// Greys, black and white carry no brand identity.
const ACHROMATIC_SATURATION: f64 = 0.12;

/// `#1B4AA0`, `1b4aa0`, `#abc` or `#RRGGBBAA` (alpha is dropped).
pub fn parse_hex(value: &str) -> Option<[u8; 3]> {
    let value = value.trim_matches(python_space);
    let digits = value.strip_prefix('#').unwrap_or(value).as_bytes();
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let nibble = |i: usize| (digits[i] as char).to_digit(16).unwrap_or(0) as u8;
    match digits.len() {
        3 => Some([0, 1, 2].map(|i| nibble(i) * 17)),
        6 | 8 => Some([0, 2, 4].map(|i| nibble(i) * 16 + nibble(i + 1))),
        _ => None,
    }
}

/// Characters `str.strip()` removes: Unicode whitespace plus four separators.
fn python_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn linearise(channel: u8) -> f64 {
    let value = f64::from(channel) / 255.0;
    if value <= 0.04045 {
        value / 12.92
    } else {
        ((value + 0.055) / 1.055).powf(2.4)
    }
}

/// sRGB to CIELAB under D65.
pub fn to_lab(rgb: [u8; 3]) -> Triple {
    let [r, g, b] = rgb.map(linearise);
    let x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) * 100.0;
    let y = (0.2126729 * r + 0.7151522 * g + 0.0721750 * b) * 100.0;
    let z = (0.0193339 * r + 0.1191920 * g + 0.9503041 * b) * 100.0;
    let f = |t: f64| {
        if t > 216.0 / 24389.0 {
            t.powf(1.0 / 3.0)
        } else {
            (841.0 / 108.0) * t + 4.0 / 29.0
        }
    };
    let (fx, fy, fz) = (f(x / WHITE.0), f(y / WHITE.1), f(z / WHITE.2));
    (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))
}

/// CIE ΔE₂₀₀₀ between two CIELAB colours (CIE 142-2001, kL = kC = kH = 1).
pub fn delta_e_2000((l1, a1, b1): Triple, (l2, a2, b2): Triple) -> f64 {
    let pow7 = |v: f64| v.powf(7.0);
    let sin = |degrees: f64| degrees.to_radians().sin();
    let cos = |degrees: f64| degrees.to_radians().cos();

    let c_bar = (a1.hypot(b1) + a2.hypot(b2)) / 2.0;
    let g = if c_bar == 0.0 {
        0.5
    } else {
        0.5 * (1.0 - (pow7(c_bar) / (pow7(c_bar) + pow7(25.0))).sqrt())
    };
    let (a1p, a2p) = ((1.0 + g) * a1, (1.0 + g) * a2);
    let (c1p, c2p) = (a1p.hypot(b1), a2p.hypot(b2));

    let hue = |ap: f64, bp: f64| {
        if ap == 0.0 && bp == 0.0 {
            return 0.0;
        }
        let angle = bp.atan2(ap).to_degrees();
        if angle < 0.0 { angle + 360.0 } else { angle }
    };
    let (h1p, h2p) = (hue(a1p, b1), hue(a2p, b2));

    let d_lp = l2 - l1;
    let d_cp = c2p - c1p;
    let grey = c1p * c2p == 0.0;
    let gap = h2p - h1p;
    let d_hue = if grey {
        0.0
    } else if gap.abs() <= 180.0 {
        gap
    } else if gap > 180.0 {
        gap - 360.0
    } else {
        gap + 360.0
    };
    let d_hp = 2.0 * (c1p * c2p).sqrt() * (d_hue.to_radians() / 2.0).sin();

    let l_bar = (l1 + l2) / 2.0;
    let c_bar_p = (c1p + c2p) / 2.0;
    let sum = h1p + h2p;
    let h_bar = if grey {
        sum
    } else if gap.abs() <= 180.0 {
        sum / 2.0
    } else if sum < 360.0 {
        (sum + 360.0) / 2.0
    } else {
        (sum - 360.0) / 2.0
    };

    let t =
        1.0 - 0.17 * cos(h_bar - 30.0) + 0.24 * cos(2.0 * h_bar) + 0.32 * cos(3.0 * h_bar + 6.0)
            - 0.20 * cos(4.0 * h_bar - 63.0);
    let d_theta = 30.0 * (-((h_bar - 275.0) / 25.0).powi(2)).exp();
    let r_c = if c_bar_p == 0.0 {
        0.0
    } else {
        2.0 * (pow7(c_bar_p) / (pow7(c_bar_p) + pow7(25.0))).sqrt()
    };
    let r_t = -r_c * sin(2.0 * d_theta);

    let l_offset = (l_bar - 50.0).powi(2);
    let s_l = 1.0 + (0.015 * l_offset) / (20.0 + l_offset).sqrt();
    let s_c = 1.0 + 0.045 * c_bar_p;
    let s_h = 1.0 + 0.015 * c_bar_p * t;
    let (l, c, h) = (d_lp / s_l, d_cp / s_c, d_hp / s_h);
    (l.powi(2) + c.powi(2) + h.powi(2) + r_t * c * h).sqrt()
}

/// Distance between two hex colours, infinite when either is not a colour.
pub fn distance(a: &str, b: &str) -> f64 {
    match (parse_hex(a), parse_hex(b)) {
        (Some(a), Some(b)) if a == b => 0.0,
        (Some(a), Some(b)) => delta_e_2000(to_lab(a), to_lab(b)),
        _ => f64::INFINITY,
    }
}

/// Whether a colour can attribute an app to a bank at all.
pub fn is_brand(value: &str) -> bool {
    let Some(rgb) = parse_hex(value) else {
        return false;
    };
    let [r, g, b] = rgb.map(f64::from);
    let (high, low) = (r.max(g).max(b), r.min(g).min(b));
    if high == 0.0 {
        return false;
    }
    let saturation = (high - low) / high;
    saturation >= ACHROMATIC_SATURATION && !(high > 240.0 && saturation < 0.2) && high > 24.0
}

/// Index of and distance to the first nearest palette entry for each colour.
pub fn nearest<T: AsRef<str>>(colors: &[T], palette: &[T]) -> Vec<Option<(usize, f64)>> {
    let labs: Vec<_> = palette
        .iter()
        .map(|c| parse_hex(c.as_ref()).map(|rgb| (rgb, to_lab(rgb))))
        .collect();
    colors
        .iter()
        .map(|color| {
            let rgb = parse_hex(color.as_ref())?;
            let lab = to_lab(rgb);
            let mut best: Option<(usize, f64)> = None;
            for (i, candidate) in labs.iter().enumerate() {
                let Some((other, other_lab)) = candidate else {
                    continue;
                };
                let d = if *other == rgb {
                    0.0
                } else {
                    delta_e_2000(lab, *other_lab)
                };
                if best.is_none_or(|(_, b)| d < b) {
                    best = Some((i, d));
                }
            }
            best
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference pairs published by Sharma, Wu and Dalal (2005).
    #[test]
    fn matches_the_published_reference_pairs() {
        for (a, b, expected) in [
            ((50.0, 2.6772, -79.7751), (50.0, 0.0, -82.7485), 2.0425),
            ((50.0, 3.1571, -77.2803), (50.0, 0.0, -82.7485), 2.8615),
            ((50.0, -1.3802, -84.2814), (50.0, 0.0, -82.7485), 1.0000),
            ((50.0, 0.0, 0.0), (50.0, -1.0, 2.0), 2.3669),
            ((50.0, 2.49, -0.001), (50.0, -2.49, 0.0009), 7.1792),
            ((50.0, 2.5, 0.0), (73.0, 25.0, -18.0), 27.1492),
            ((50.0, 2.5, 0.0), (56.0, -27.0, -3.0), 31.9030),
            (
                (60.2574, -34.0099, 36.2677),
                (60.4626, -34.1751, 39.4387),
                1.2644,
            ),
            (
                (22.7233, 20.0904, -46.6940),
                (23.0331, 14.9730, -42.5619),
                2.0373,
            ),
            (
                (2.0776, 0.0795, -1.1350),
                (0.9033, -0.0636, -0.5514),
                0.9082,
            ),
        ] {
            let got = delta_e_2000(a, b);
            assert!((got - expected).abs() < 1e-4, "{a:?} {b:?} {got}");
            assert!((delta_e_2000(b, a) - got).abs() < 1e-12);
        }
    }

    #[test]
    fn hex_forms() {
        assert_eq!(parse_hex(" #1b4AA0\n"), Some([0x1b, 0x4a, 0xa0]));
        assert_eq!(parse_hex("abc"), Some([0xaa, 0xbb, 0xcc]));
        assert_eq!(parse_hex("#11223344"), Some([0x11, 0x22, 0x33]));
        for bad in [
            "", "#", "##112233", "#12", "#12345", "#1234567", "#ggg", "#é1",
        ] {
            assert_eq!(parse_hex(bad), None, "{bad}");
        }
    }

    #[test]
    fn greys_are_not_brand_colours() {
        for grey in ["#000", "#fff", "#808080", "#111410", "#fdf0f0", "nope"] {
            assert!(!is_brand(grey), "{grey}");
        }
        assert!(is_brand("#1B4AA0") && is_brand("#EB6E1F"));
    }

    #[test]
    fn nearest_prefers_the_first_of_equals_and_skips_junk() {
        let palette = ["junk", "#ff0000", "#1C4CA5", "#1c4ca5"];
        let got = nearest(&["#1C4CA5", "nope", "#fe0000"], &palette);
        assert_eq!(got[0], Some((2, 0.0)));
        assert_eq!(got[1], None);
        assert_eq!(got[2].unwrap().0, 1);
        assert_eq!(nearest(&["#fff"], &["x"]), [None]);
        assert_eq!(distance("#fff", "x"), f64::INFINITY);
    }
}
