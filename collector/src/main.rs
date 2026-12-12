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
    // Here produces regex in my code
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

#[cfg(test)] // this box exists only during cargo test  // FOR COMPARISION WE ALSO HAVE TO NEED REGEX AND PARSER LINE 

mod tests {
    // open a box named tests
    use super::*; // connect it to the code outside (*= everything )

    #[test] // run this -> cargo test run section by section 
    fn failed_password_root() {
        // each one = a small main ()

        let pattern = build_pattern(); // we need regex producer
        let line = "Dec  9 14:03:21 target sshd[812]: Failed password for root from 203.0.113.45 port 51234 ssh2"; // its copied from txt auth from 1st row 
        let got = parse_line(&pattern, line); // when we dont have regex parse_line can not work because parse_line(pattern: Regex& )
        let expected = Some(Attempt {
            // we need struct again for compare they have to be same struct variables
            result: "Failed".to_string(),
            method: "password".to_string(),
            username: "root".to_string(),
            ip: "203.0.113.45".to_string(), // for using struct string we have to write to_string
        });
        assert_eq!(got, expected); //asser_eq! is macro  it means got and expected have to be same  
    }

    #[test]
    fn failed_password_invalid_user() {
        let pattern = build_pattern();
        let line = "Dec  9 14:03:25 target sshd[815]: Failed password for invalid user admin from 198.51.100.7 port 40022 ssh2";
        let got = parse_line(&pattern, line);
        let expected = Some(Attempt {
            result: "Failed".to_string(),
            method: "password".to_string(),
            username: "admin".to_string(),
            ip: "198.51.100.7".to_string(),
        });
        assert_eq!(got, expected);
    }

    #[test]
    fn accepted_publickey() {
        let pattern = build_pattern();
        let line = "Dec  9 14:06:10 target sshd[930]: Accepted publickey for student from 10.0.2.2 port 49822 ssh2";
        let got = parse_line(&pattern, line);
        let expected = Some(Attempt {
            result: "Accepted".to_string(),
            method: "publickey".to_string(),
            username: "student".to_string(),
            ip: "10.0.2.2".to_string(),
        });
        assert_eq!(got, expected);
    }

    #[test]
    fn cron_line_is_skipped() {
        let pattern = build_pattern();
        let line = "Dec  9 14:05:02 target CRON[901]: pam_unix(cron:session): session opened for user root";
        let got = parse_line(&pattern, line);
        assert_eq!(got, None);
    }
}
