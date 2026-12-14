/// Model a warm collector in tests that isolate delivery or checkpoint behavior.
pub fn warm_ranges() {
    let ranges = derecho_core::agents::address_feeds()
        .into_iter()
        .map(|(name, _)| {
            let range = match name.as_str() {
                "GPTBot" => "20.171.206.0/24",
                "PerplexityBot" => "107.20.236.150/32",
                _ => "192.0.2.0/24",
            };
            (name, vec![range.to_string()])
        })
        .collect();
    derecho_core::botip::update_dynamic_bot_ips(ranges, chrono::Utc::now().timestamp());
    assert!(derecho_core::botip::has_fresh_ranges());
}
