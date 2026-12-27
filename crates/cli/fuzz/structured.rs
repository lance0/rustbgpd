//! Deterministic structure-aware mutations: recipes start from checked-in
//! fixtures and change, drop, repeat, reorder, and combine fields so most
//! generated inputs still parse and reach cross-field rules. Raw inputs do
//! not start with [`MAGIC`] and keep the target's original behaviour.

pub const MAGIC: &[u8] = b"RSFG1";
const MAX_OPS: usize = 24;

pub fn payload(data: &[u8]) -> Option<&[u8]> {
    data.strip_prefix(MAGIC)
}

#[derive(Clone)]
enum TPath {
    Key(String),
    Index(usize),
}

fn collect_toml_paths(
    value: &toml::Value,
    prefix: &mut Vec<TPath>,
    all: &mut Vec<Vec<TPath>>,
    scalars: &mut Vec<Vec<TPath>>,
    arrays: &mut Vec<Vec<TPath>>,
) {
    match value {
        toml::Value::Table(table) => {
            for key in table.keys() {
                prefix.push(TPath::Key(key.clone()));
                all.push(prefix.clone());
                if table
                    .get(key)
                    .is_some_and(|v| !v.is_table() && !v.is_array())
                {
                    scalars.push(prefix.clone());
                }
                if table.get(key).is_some_and(toml::Value::is_array) {
                    arrays.push(prefix.clone());
                }
                if let Some(child) = table.get(key) {
                    collect_toml_paths(child, prefix, all, scalars, arrays);
                }
                prefix.pop();
            }
        }
        toml::Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                prefix.push(TPath::Index(index));
                all.push(prefix.clone());
                if !child.is_table() && !child.is_array() {
                    scalars.push(prefix.clone());
                }
                if child.is_array() {
                    arrays.push(prefix.clone());
                }
                collect_toml_paths(child, prefix, all, scalars, arrays);
                prefix.pop();
            }
        }
        _ => {}
    }
}

fn toml_mut<'a>(root: &'a mut toml::Value, path: &[TPath]) -> Option<&'a mut toml::Value> {
    let mut current = root;
    for step in path {
        current = match step {
            TPath::Key(key) => current.as_table_mut()?.get_mut(key)?,
            TPath::Index(index) => current.as_array_mut()?.get_mut(*index)?,
        };
    }
    Some(current)
}

fn remove_toml(root: &mut toml::Value, path: &[TPath]) {
    let Some((last, parent_path)) = path.split_last() else {
        return;
    };
    let Some(parent) = toml_mut(root, parent_path) else {
        return;
    };
    match (last, parent) {
        (TPath::Key(key), toml::Value::Table(table)) => {
            table.remove(key);
        }
        (TPath::Index(index), toml::Value::Array(items)) if *index < items.len() => {
            items.remove(*index);
        }
        _ => {}
    }
}

fn scalar_vocab(selector: u8) -> toml::Value {
    match selector % 18 {
        0 => toml::Value::Boolean(true),
        1 => toml::Value::Boolean(false),
        2 => toml::Value::Integer(0),
        3 => toml::Value::Integer(1),
        4 => toml::Value::Integer(2),
        5 => toml::Value::Integer(3),
        6 => toml::Value::Integer(90),
        7 => toml::Value::Integer(100),
        8 => toml::Value::Integer(255),
        9 => toml::Value::Integer(256),
        10 => toml::Value::Integer(65_535),
        11 => toml::Value::Integer(65_536),
        12 => toml::Value::Integer(4_294_967_295),
        13 => toml::Value::String(String::new()),
        14 => toml::Value::String("192.0.2.1".to_owned()),
        15 => toml::Value::String("2001:db8::1".to_owned()),
        16 => toml::Value::String("AS65000".to_owned()),
        _ => toml::Value::String("strict".to_owned()),
    }
}

fn apply_toml_ops(value: &mut toml::Value, payload: &[u8], donors: &[toml::Value]) {
    let mut cursor = 0;
    for _ in 0..MAX_OPS {
        let Some(&kind) = payload.get(cursor) else {
            break;
        };
        let a = usize::from(payload.get(cursor + 1).copied().unwrap_or(0));
        let b = usize::from(payload.get(cursor + 2).copied().unwrap_or(0));
        let c = payload.get(cursor + 3).copied().unwrap_or(0);
        cursor += 4;
        let mut all = Vec::new();
        let mut scalars = Vec::new();
        let mut arrays = Vec::new();
        collect_toml_paths(value, &mut Vec::new(), &mut all, &mut scalars, &mut arrays);
        match kind % 6 {
            0 => {
                if let Some(path) = scalars.get((a | (b << 8)) % scalars.len().max(1))
                    && let Some(node) = toml_mut(value, path)
                {
                    *node = scalar_vocab(c);
                }
            }
            1 => {
                if !scalars.is_empty() {
                    let target = scalars[a % scalars.len()].clone();
                    let source = scalars[(a + b + 1) % scalars.len()].clone();
                    if let Some(copied) = toml_mut(value, &source).cloned()
                        && let Some(node) = toml_mut(value, &target)
                    {
                        *node = copied;
                    }
                }
            }
            2 => {
                if let Some(path) = all.get((a | (b << 8)) % all.len().max(1)) {
                    remove_toml(value, path);
                }
            }
            3 => {
                if let Some(path) = arrays.get(usize::from(c) % arrays.len().max(1))
                    && let Some(toml::Value::Array(items)) = toml_mut(value, path)
                    && !items.is_empty()
                {
                    let index = a % items.len();
                    let item = items[index].clone();
                    items.insert(index + 1, item);
                }
            }
            4 => {
                if let Some(path) = arrays.get(a % arrays.len().max(1))
                    && let Some(toml::Value::Array(items)) = toml_mut(value, path)
                    && items.len() >= 2
                {
                    let left = b % items.len();
                    let right = (b + 1 + usize::from(c)) % items.len();
                    items.swap(left, right);
                }
            }
            _ => {
                if let Some(donor) = donors.get(usize::from(c) % donors.len().max(1))
                    && let (Some(target), Some(source)) = (value.as_table_mut(), donor.as_table())
                {
                    let keys: Vec<&String> = source.keys().collect();
                    if !keys.is_empty() {
                        let key = keys[a % keys.len()];
                        let incoming = source[key].clone();
                        match (target.get_mut(key), incoming) {
                            (Some(toml::Value::Array(existing)), toml::Value::Array(extra)) => {
                                existing.extend(extra);
                            }
                            (_, incoming) => {
                                target.insert(key.clone(), incoming);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Mutate a TOML fixture by structural field operations.
pub fn mutate_toml(base: &str, payload: &[u8], donors: &[&str]) -> String {
    let Ok(mut value) = toml::from_str::<toml::Value>(base) else {
        return base.to_owned();
    };
    let donor_values: Vec<toml::Value> = donors
        .iter()
        .filter_map(|donor| toml::from_str(donor).ok())
        .collect();
    apply_toml_ops(&mut value, payload, &donor_values);
    toml::to_string(&value).unwrap_or_else(|_| base.to_owned())
}

#[allow(dead_code)]
fn line_vocab(selector: u8) -> &'static str {
    const TOKENS: &[&str] = &[
        "0",
        "1",
        "3",
        "90",
        "100",
        "65535",
        "65536",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "local",
        "remote",
        "ipv4",
        "ipv6",
        "192.0.2.1",
        "2001:db8::1",
        "65000",
        "peer-group",
        "activate",
        "import",
        "export",
        "all",
        "allow",
        "deny",
        "strict",
        "none",
        "shutdown",
    ];
    TOKENS[usize::from(selector) % TOKENS.len()]
}

/// Mutate a line-oriented configuration fixture while keeping most lines
/// syntactically meaningful.
#[allow(dead_code)]
pub fn mutate_lines(base: &str, payload: &[u8], donors: &[&str]) -> String {
    let mut lines: Vec<String> = base.lines().map(str::to_owned).collect();
    let donor_lines: Vec<String> = donors
        .iter()
        .flat_map(|donor| donor.lines().map(str::to_owned))
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut cursor = 0;
    for _ in 0..MAX_OPS {
        let Some(&kind) = payload.get(cursor) else {
            break;
        };
        let a = usize::from(payload.get(cursor + 1).copied().unwrap_or(0));
        let b = usize::from(payload.get(cursor + 2).copied().unwrap_or(0));
        let c = payload.get(cursor + 3).copied().unwrap_or(0);
        cursor += 4;
        if lines.is_empty() {
            break;
        }
        match kind % 5 {
            0 => {
                let index = a % lines.len();
                let trimmed = lines[index].trim_start();
                let indent = &lines[index][..lines[index].len() - trimmed.len()];
                if trimmed.is_empty()
                    || trimmed.starts_with('!')
                    || trimmed.starts_with('#')
                    || trimmed.starts_with('}')
                {
                    continue;
                }
                let mut words: Vec<String> =
                    trimmed.split_whitespace().map(str::to_owned).collect();
                if !words.is_empty() {
                    let word = b % words.len();
                    words[word] = line_vocab(c).to_owned();
                    lines[index] = format!("{indent}{}", words.join(" "));
                }
            }
            1 => {
                let index = a % lines.len();
                if lines.len() > 1 {
                    lines.remove(index);
                }
            }
            2 => {
                let index = a % lines.len();
                let copy = lines[index].clone();
                lines.insert(index + 1, copy);
            }
            3 => {
                if lines.len() >= 2 {
                    let left = a % lines.len();
                    let right = (left + 1 + b) % lines.len();
                    lines.swap(left, right);
                }
            }
            _ => {
                if let Some(donor) = donor_lines.get(c as usize % donor_lines.len().max(1)) {
                    let index = a % (lines.len() + 1);
                    lines.insert(index, donor.clone());
                }
            }
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}
