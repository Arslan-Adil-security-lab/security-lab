use regex::Regex; // we added from out regex add
use std::fs; // from rust std-> fs= file system

fn main() {
    let content = fs::read_to_string("samples/auth_sample.txt") // let content variable read all auth_sample.txt , it reaches there with read_to_string it is able read all txt format
        .expect("failed to read sample log file"); // try expect in python when file is not there or is not able read gives Err message 

    //   (Failed|Accepted) -> caps[1] = result   ("Failed" or "Accepted")
    //(password|publickey)   -> caps[2] = method   (how the login was tried)
    //   (\w+)             -> caps[3] = username (one word: letters, digits, _)
    //   ([\d.]+)          -> caps[4] = ip       (digits and dots, e.g. 203.0.113.45)
    // r"..." is a raw string, so \w and \d reach the regex unchanged.

    let pattern = Regex::new(
        r"(Failed|Accepted) (password|publickey) for (?:invalid user )?(\w+) from ([\d.]+)",
    ) //
    .expect("invalid regex pattern"); // it demonstrates Err when it's malformed 

    for line in content.lines() {
        match pattern.captures(line) {
            // /captures() method is regex's method without regex that method can not work it captures every bracket
            Some(caps) => {
                // caps is variable name
                let result = &caps[1];
                let method = &caps[2];
                let username = &caps[3];
                let ip = &caps[4];

                println!("MATCH result={result} method={method} user={username} ip={ip} ");
            }
            None => println!("SKIP {line}"),
        }
    }
}
