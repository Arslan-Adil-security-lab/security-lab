use std::fs;

fn main() {
    let content = fs::read_to_string("samples/auth_sample.txt") // let content variable read all auth_sample.txt , it reaches there with read_to_string it is able read all txt format 
        .expect("failed to read sample log file"); // try expect in python when file is not there or is not able read gives Err message 

    for line in content.lines() {
        // content.lines string method it makes seperate evert lines
        println!("{line}"); // format string it'll be filled for every line 
    }
}
