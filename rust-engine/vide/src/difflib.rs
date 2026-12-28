//! `difflib.SequenceMatcher(None, a, b).ratio()`, including the heuristic that
//! ignores popular characters in long strings. VIDE's thresholds were tuned
//! against exactly this measure, so a "better" one would move verdicts.
use std::collections::HashMap;

struct Matcher<'a> {
    a: &'a [u32],
    b: &'a [u32],
    positions: HashMap<u32, Vec<usize>>,
    /// Length of the common run ending at `b[j - 1]`, for the previous and the
    /// current character of `a`. Offset by one so that `j == 0` needs no check.
    previous: Vec<usize>,
    current: Vec<usize>,
}

impl Matcher<'_> {
    /// Longest block in `a[alo..ahi]` and `b[blo..bhi]`; earliest in `a`, then
    /// in `b`, among equals.
    fn longest(&mut self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> [usize; 3] {
        let (mut i, mut j, mut size) = (alo, blo, 0);
        let within = |list: &Vec<usize>| {
            let start = list.partition_point(|&j| j < blo);
            start..start + list[start..].partition_point(|&j| j < bhi)
        };
        let mut last: Option<u32> = None;
        for (x, c) in self.a[alo..ahi].iter().enumerate() {
            if let Some(list) = self.positions.get(c) {
                for &y in &list[within(list)] {
                    let run = self.previous[y] + 1;
                    self.current[y + 1] = run;
                    if run > size {
                        (i, j, size) = (alo + x + 1 - run, y + 1 - run, run);
                    }
                }
            }
            if let Some(list) = last.and_then(|c| self.positions.get(&c)) {
                for &y in &list[within(list)] {
                    self.previous[y + 1] = 0;
                }
            }
            std::mem::swap(&mut self.previous, &mut self.current);
            last = Some(*c);
        }
        if let Some(list) = last.and_then(|c| self.positions.get(&c)) {
            for &y in &list[within(list)] {
                self.previous[y + 1] = 0;
            }
        }
        // Popular characters cannot start a match but may extend one.
        while i > alo && j > blo && self.a[i - 1] == self.b[j - 1] {
            (i, j, size) = (i - 1, j - 1, size + 1);
        }
        while i + size < ahi && j + size < bhi && self.a[i + size] == self.b[j + size] {
            size += 1;
        }
        [i, j, size]
    }
}

/// Takes code points, because Python text can hold ones `char` cannot.
pub fn ratio(a: &[u32], b: &[u32]) -> f64 {
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    let mut positions: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, &c) in b.iter().enumerate() {
        positions.entry(c).or_default().push(i);
    }
    if b.len() >= 200 {
        let popular = b.len() / 100 + 1;
        positions.retain(|_, list| list.len() <= popular);
    }
    let mut matcher = Matcher {
        a,
        b,
        positions,
        previous: vec![0; b.len() + 1],
        current: vec![0; b.len() + 1],
    };
    let mut matches = 0;
    let mut queue = vec![(0, a.len(), 0, b.len())];
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let [i, j, size] = matcher.longest(alo, ahi, blo, bhi);
        if size == 0 {
            continue;
        }
        matches += size;
        if alo < i && blo < j {
            queue.push((alo, i, blo, j));
        }
        if i + size < ahi && j + size < bhi {
            queue.push((i + size, ahi, j + size, bhi));
        }
    }
    2.0 * matches as f64 / total as f64
}

#[cfg(test)]
mod tests {
    fn ratio(a: &str, b: &str) -> f64 {
        let points = |s: &str| s.chars().map(u32::from).collect::<Vec<_>>();
        super::ratio(&points(a), &points(b))
    }

    #[test]
    fn known_ratios() {
        for (a, b, expected) in [
            ("", "", 1.0),
            ("a", "", 0.0),
            ("abcd", "bcde", 0.75),
            ("abxcd", "abcd", 8.0 / 9.0),
            ("qabxcd", "abycdf", 8.0 / 12.0),
            ("é₹", "₹é", 0.5),
        ] {
            assert_eq!(ratio(a, b), expected, "{a} {b}");
        }
    }

    /// From CPython's test suite: in a long string the popular character is
    /// ignored as an anchor, in a short one it is not.
    #[test]
    fn popular_characters() {
        let long = "b".repeat(200);
        assert_eq!(ratio(&long, &format!("a{long}")), 0.0);
        let short = "b".repeat(100);
        let expected = 200.0 / 201.0;
        assert_eq!(ratio(&short, &format!("a{short}")), expected);
    }
}
