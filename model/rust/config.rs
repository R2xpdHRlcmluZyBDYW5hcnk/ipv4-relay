use crate::platform::with_io;
mod native {
    include!("../../src/config.rs");
}
pub use native::{Config, valid_ifname};

pub fn read(_: &std::path::Path) -> anyhow::Result<Config> {
    let routes = with_io(|io| io.routes);
    let mut interfaces = std::collections::BTreeMap::new();
    for &id in crate::fixtures::INTERFACES {
        let name = format!("if{id}");
        interfaces.insert(
            name.clone(),
            Some(native::InterfaceConfig {
                ifname: Some(name),
                master: Some(id >= 3),
                arpproxy_routing: Some(routes),
            }),
        );
    }
    Ok(Config {
        interfaces,
        global: None,
    })
}
