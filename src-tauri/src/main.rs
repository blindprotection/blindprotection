// Niente finestra di console in più su Windows nelle build di rilascio.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    blind_protection_lib::run();
}
