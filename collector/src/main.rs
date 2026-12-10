use regex::Regex;
use std::fs;

// One parsed SSH login attempt = one row in our table
#[derive(Debug, PartialEq)] //print with{:?} demonstrates row by row. PartialEq: compare with= in tests 
struct Attempt {
    result: String,   // Failed / Accepted
    method: String,   // password / publickey
    username: String, // e.g. "root", "admin", "student"
    ip: String,       // e.g. "203.0.113.45"
}

// Build the regex once and reuse it
fn build_pattern() -> Regex {
    // -> means : return to regex
    // (Failed|Accepted)    -> caps[1] = result
    // (password|publickey) -> caps[2] = method
    // (?:invalid user )?   -> optional, not captured
    // (\w+)                -> caps[3] = username
    // ([\d.]+)             -> caps[4] = ip
    Regex::new(r"(Failed|Accepted) (password|publickey) for (?:invalid user )?(\w+) from ([\d.]+)")
        .expect("invalid regex pattern") // try expect in python ig the regex pattern itself is malformed
}

// Turn one log line into an Attempt, or None if it is not an SSH login line
fn parse_line(pattern: &Regex, line: &str) -> Option<Attempt> {
    // capture is method of our Regex(it doesnt exist on plain strings )
    // it tries the pattern on this one line, left to right
    let caps = pattern.captures(line)?; //  ;? -> no match -> return None right away
    Some(Attempt {
        // Some fills with structure data
        result: caps[1].to_string(),
        method: caps[2].to_string(),
        username: caps[3].to_string(),
        ip: caps[4].to_string(),
    })
}

fn main() {
    let content = fs::read_to_string("samples/auth_sample.txt") // read to string all txt format
        .expect("failed to read sample log file"); // try expect in pyrhon when regex pattern itself is malformed Err
    let pattern = build_pattern(); // called method -> (to) pattern

    for line in content.lines() {
        // content.lines(): split the whole file text into separate lines
        match parse_line(&pattern, line) {
            Some(attempt) => println!("MATCH {attempt:?}"),
            None => println!("SKIP  {line}"),
        }
    }
}
