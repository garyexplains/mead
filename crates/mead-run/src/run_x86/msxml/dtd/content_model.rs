use std::collections::HashSet;

/// Automaton with an initial state of 0 and an accepting state of 1.
#[derive(Default)]
pub(super) struct ContentModel<'a> {
    states: Vec<Vec<(Option<&'a str>, usize)>>,
}

impl<'a> ContentModel<'a> {
    pub(super) fn parse(mut input: &'a str) -> Option<Self> {
        let mut model = Self::default();
        model.state();
        model.state();
        model.particle(&mut input, 0, 1, 0)?;
        input.trim().is_empty().then_some(model)
    }

    fn state(&mut self) -> usize {
        let index = self.states.len();
        self.states.push(Vec::new());
        index
    }

    fn epsilon(&mut self, from: usize, to: usize) {
        self.states[from].push((None, to));
    }

    fn particle(
        &mut self,
        input: &mut &'a str,
        from: usize,
        to: usize,
        depth: usize,
    ) -> Option<()> {
        if depth == 128 {
            return None;
        }
        *input = input.trim_start();
        let start = self.state();
        let end = self.state();
        self.epsilon(from, start);
        if let Some(rest) = input.strip_prefix('(') {
            *input = rest;
            let first_end = self.state();
            self.particle(input, start, first_end, depth + 1)?;
            let separator = input.trim_start().chars().next()?;
            let mut previous = first_end;
            if separator == '|' {
                self.epsilon(first_end, end);
            }
            if matches!(separator, ',' | '|') {
                while let Some(rest) = input.trim_start().strip_prefix(separator) {
                    *input = rest;
                    let next = self.state();
                    let branch = if separator == '|' { start } else { previous };
                    self.particle(input, branch, next, depth + 1)?;
                    if separator == '|' {
                        self.epsilon(next, end);
                    }
                    previous = next;
                }
            }
            if separator != '|' {
                self.epsilon(previous, end);
            }
            *input = input.trim_start().strip_prefix(')')?;
        } else {
            let length = input
                .find(|ch: char| {
                    ch.is_whitespace() || matches!(ch, '(' | ')' | '|' | ',' | '?' | '*' | '+')
                })
                .unwrap_or(input.len());
            let name = &input[..length];
            if name.is_empty() || name.starts_with(['#', '%']) {
                return None;
            }
            self.states[start].push((Some(name), end));
            *input = &input[length..];
        }
        self.epsilon(end, to);
        if let Some(quantifier @ (b'?' | b'*' | b'+')) = input.as_bytes().first().copied() {
            *input = &input[1..];
            if quantifier != b'+' {
                self.epsilon(from, to);
            }
            if quantifier != b'?' {
                self.epsilon(end, start);
            }
        }
        Some(())
    }

    fn closure(&self, seeds: impl IntoIterator<Item = usize>) -> HashSet<usize> {
        let mut pending: Vec<_> = seeds.into_iter().collect();
        let mut reached = HashSet::new();
        while let Some(state) = pending.pop() {
            if reached.insert(state) {
                pending.extend(
                    self.states[state]
                        .iter()
                        .filter_map(|&(name, next)| name.is_none().then_some(next)),
                );
            }
        }
        reached
    }

    pub(super) fn matches<'b>(&self, names: impl IntoIterator<Item = &'b str>) -> bool {
        let mut active = self.closure([0]);
        for name in names {
            active = self.closure(active.iter().flat_map(|&state| {
                self.states[state]
                    .iter()
                    .filter_map(move |&(label, next)| (label == Some(name)).then_some(next))
            }));
            if active.is_empty() {
                return false;
            }
        }
        active.contains(&1)
    }
}
