//! ESIL plugins (`libr/esil/p/esil_*.c`): `null`, `dummy` and
//! `forth`.
//!
//! A plugin registers custom ops and/or interrupt/syscall handlers
//! on a [`Machine`] when activated (the reference's `aeL <name>`)
//! and removes them when deactivated (`aeL- <name>`). The names in
//! [`esil_plugin_names`] are in the reference `Le`/`aeL` list order
//! (alphabetical).
//!
//! Behaviour verified live against the reference 6.2.7 `r2`:
//! - `aeL forth` prints `INFO: esil.forth: Activated`; `ae 1,2,OVER`
//!   then `aesl` prints `1,2,1`; exit prints
//!   `INFO: esil.forth: Deactivated`. The activation/deactivation
//!   lines are reproduced here with `eprintln!` (the reference
//!   emits them via `R_LOG_INFO`).
//! - `aeL dummy` prints `INFO: esil.dummy: Activated`;
//!   `ae dummy_op` prints `INFO: Dummy: Operation executed`.
//!   The dummy op, interrupt (1337) and syscall (1337) handlers
//!   otherwise do nothing and return success.
//! - `null` registers nothing at all.

use crate::{EsilHandler, EsilOp, Machine, Result};

/// An ESIL plugin: init/fini hooks over a machine.
pub trait EsilPlugin: Sync {
    /// Plugin name, as listed by the reference `Le`/`aeL`.
    fn name(&self) -> &'static str;
    /// One-line description, from the plugin's `meta.desc`.
    fn description(&self) -> &'static str;
    /// Register the plugin's ops and handlers (the reference's `init`).
    fn init(&self, machine: &mut Machine);
    /// Remove the plugin's ops and handlers (the reference's `fini`).
    fn fini(&self, machine: &mut Machine);
}

/// The `null` plugin: init/fini do nothing, no ops or handlers.
pub struct NullPlugin;

impl EsilPlugin for NullPlugin {
    fn name(&self) -> &'static str {
        "null"
    }

    fn description(&self) -> &'static str {
        "null esil plugin"
    }

    fn init(&self, _machine: &mut Machine) {}

    fn fini(&self, _machine: &mut Machine) {}
}

/// The `dummy` plugin: a `dummy_op` custom op plus interrupt and
/// syscall handlers on number 1337, all no-ops that log a line
/// (like the reference's `R_LOG_INFO` calls).
pub struct DummyPlugin;

fn dummy_op(_machine: &mut Machine) -> Result<()> {
    eprintln!("INFO: Dummy: Operation executed");
    Ok(())
}

fn dummy_interrupt(_machine: &mut Machine, intr: u32) -> Result<()> {
    eprintln!("INFO: Dummy: Interrupt {intr} fired");
    Ok(())
}

fn dummy_syscall(_machine: &mut Machine, sysc: u32) -> Result<()> {
    eprintln!("INFO: Dummy: Syscall {sysc} called");
    Ok(())
}

impl EsilPlugin for DummyPlugin {
    fn name(&self) -> &'static str {
        "dummy"
    }

    fn description(&self) -> &'static str {
        "dummy esil plugin"
    }

    fn init(&self, machine: &mut Machine) {
        machine.register_op("dummy_op", dummy_op as EsilOp);
        machine.register_interrupt(1337, dummy_interrupt as EsilHandler);
        machine.register_syscall(1337, dummy_syscall as EsilHandler);
        eprintln!("INFO: esil.dummy: Activated");
    }

    fn fini(&self, machine: &mut Machine) {
        if machine.has_op("dummy_op") {
            machine.unregister_op("dummy_op");
        }
        machine.unregister_interrupt(1337);
        machine.unregister_syscall(1337);
        eprintln!("INFO: esil.dummy: Deactivated");
    }
}

/// The `forth` plugin: the Forth `OVER` word (copy the second stack
/// item to the top).
pub struct ForthPlugin;

fn esil_over(machine: &mut Machine) -> Result<()> {
    let a = machine.pop_item()?;
    let b = machine.pop_item()?;
    machine.push_item(b.clone());
    machine.push_item(a);
    machine.push_item(b);
    Ok(())
}

impl EsilPlugin for ForthPlugin {
    fn name(&self) -> &'static str {
        "forth"
    }

    fn description(&self) -> &'static str {
        "forth esil plugin"
    }

    fn init(&self, machine: &mut Machine) {
        machine.register_op("OVER", esil_over as EsilOp);
        eprintln!("INFO: esil.forth: Activated");
    }

    fn fini(&self, machine: &mut Machine) {
        if machine.has_op("OVER") {
            machine.unregister_op("OVER");
        }
        eprintln!("INFO: esil.forth: Deactivated");
    }
}

/// All three reference ESIL plugins, in `Le` list order.
pub static ESIL_PLUGINS: &[&dyn EsilPlugin] = &[&DummyPlugin, &ForthPlugin, &NullPlugin];

/// Plugin names, in the reference `Le`/`aeL` list order.
pub fn esil_plugin_names() -> Vec<&'static str> {
    ESIL_PLUGINS.iter().map(|p| p.name()).collect()
}

/// Find a plugin by name.
pub fn esil_plugin(name: &str) -> Option<&'static dyn EsilPlugin> {
    ESIL_PLUGINS.iter().find(|p| p.name() == name).copied()
}

/// Activate a plugin on a machine (the reference's `aeL <name>` /
/// `r_esil_plugin_activate`). Returns false for an unknown name or
/// a plugin that is already active.
pub fn activate_plugin(machine: &mut Machine, name: &str) -> bool {
    if machine.loaded_plugins().contains(&name) {
        return false;
    }
    let Some(plugin) = esil_plugin(name) else {
        return false;
    };
    plugin.init(machine);
    machine.mark_plugin_loaded(plugin.name());
    true
}

/// Deactivate a plugin (the reference's `aeL- <name>` /
/// `r_esil_plugin_deactivate`). Returns false when the plugin was
/// not active.
pub fn deactivate_plugin(machine: &mut Machine, name: &str) -> bool {
    if !machine.loaded_plugins().contains(&name) {
        return false;
    }
    if let Some(plugin) = esil_plugin(name) {
        plugin.fini(machine);
    }
    machine.mark_plugin_unloaded(name);
    true
}

/// True when the named plugin is active on the machine.
pub fn is_plugin_active(machine: &Machine, name: &str) -> bool {
    machine.loaded_plugins().contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Machine;

    #[test]
    fn plugin_names_match_reference_le() {
        // Reference `r2 -q -c 'Le'`: dummy, forth, null.
        assert_eq!(esil_plugin_names(), ["dummy", "forth", "null"]);
        assert_eq!(
            ESIL_PLUGINS
                .iter()
                .map(|p| p.description())
                .collect::<Vec<_>>(),
            ["dummy esil plugin", "forth esil plugin", "null esil plugin"]
        );
        assert!(esil_plugin("nosuch").is_none());
    }

    #[test]
    fn forth_over_matches_reference_aesl() {
        // Reference: `aei; aeL forth; ae 1,2,OVER; aesl` prints `1,2,1`.
        let mut m = Machine::new(64);
        assert!(activate_plugin(&mut m, "forth"));
        assert!(is_plugin_active(&m, "forth"));
        m.eval("1,2,OVER").unwrap();
        assert_eq!(m.stack_values(), vec![1, 2, 1]);
        // OVER on registers keeps the register references, not values.
        let mut m = Machine::new(64);
        activate_plugin(&mut m, "forth");
        m.set_reg("rax", 10);
        m.set_reg("rbx", 20);
        m.eval("rax,rbx,OVER").unwrap();
        assert_eq!(m.stack_values(), vec![10, 20, 10]);
        // Deactivated: OVER is just an (unknown) register again.
        assert!(deactivate_plugin(&mut m, "forth"));
        m.eval("1,2,OVER").unwrap();
        assert_eq!(m.stack_values(), vec![10, 20, 10, 1, 2, 0]);
        // Twice-activate and deactivate-when-inactive are no-ops.
        assert!(activate_plugin(&mut m, "forth"));
        assert!(!activate_plugin(&mut m, "forth"));
        assert!(deactivate_plugin(&mut m, "forth"));
        assert!(!deactivate_plugin(&mut m, "forth"));
        assert!(!activate_plugin(&mut m, "nosuch"));
    }

    #[test]
    fn dummy_op_and_handlers() {
        let mut m = Machine::new(64);
        assert!(!m.trigger_interrupt(1337).unwrap());
        assert!(!m.trigger_syscall(1337).unwrap());
        assert!(activate_plugin(&mut m, "dummy"));
        assert!(m.has_op("dummy_op"));
        // dummy_op runs and leaves the stack untouched.
        m.eval("7,dummy_op").unwrap();
        assert_eq!(m.stack_values(), vec![7]);
        assert!(m.trigger_interrupt(1337).unwrap());
        assert!(m.trigger_syscall(1337).unwrap());
        assert!(!m.trigger_interrupt(42).unwrap());
        assert!(deactivate_plugin(&mut m, "dummy"));
        assert!(!m.has_op("dummy_op"));
        assert!(!m.trigger_interrupt(1337).unwrap());
        // After deactivation dummy_op is an unknown register token.
        m.eval("dummy_op").unwrap();
        assert_eq!(m.stack_values(), vec![7, 0]);
    }

    #[test]
    fn null_plugin_registers_nothing() {
        let mut m = Machine::new(64);
        assert!(activate_plugin(&mut m, "null"));
        assert!(is_plugin_active(&m, "null"));
        assert!(!m.has_op("dummy_op"));
        assert!(!m.has_op("OVER"));
        m.eval("1,2,+").unwrap();
        assert_eq!(m.stack_values(), vec![3]);
        assert!(deactivate_plugin(&mut m, "null"));
    }
}
