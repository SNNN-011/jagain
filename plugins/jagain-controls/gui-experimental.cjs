const { Ipc, Plugin, SettingsPage } = require('@opencode/plugin/gui');
const { Schema } = require('effect');
const { createComponent, createSignal } = require('solid-js');
const { randomUUID } = require('node:crypto');
const { readFileSync, renameSync, unlinkSync, writeFileSync } = require('node:fs');
const { homedir } = require('node:os');
const { join } = require('node:path');

const modeControl = Ipc.define({
  id: 'jagain-controls.mode',
  state: Schema.Boolean,
  methods: { setEnabled: { input: Schema.Boolean } },
});

function main(ctx) {
  const modePath = join(homedir(), '.config', 'opencode', 'plugin', 'jagain-mode');
  const provider = ctx.provide(modeControl, {
    state() {
      try {
        return readFileSync(modePath, 'utf8').trim() !== 'off';
      } catch (error) {
        if (error.code === 'ENOENT') return true;
        throw error;
      }
    },
    setEnabled(enabled) {
      const temporaryPath = `${modePath}.${randomUUID()}.tmp`;
      try {
        writeFileSync(temporaryPath, enabled ? 'on\n' : 'off\n', { flag: 'wx' });
        renameSync(temporaryPath, modePath);
      } catch (error) {
        try { unlinkSync(temporaryPath); } catch {}
        throw error;
      }
      provider.changed();
    },
  });
}

function setup(ctx) {
  const mode = ctx.main(modeControl);
  const ui = ctx.ui;
  const control = () => {
    const [saving, setSaving] = createSignal(false);
    return createComponent(ui.SettingsRow, {
      id: 'jagain-enabled',
      title: 'Pemeriksaan Jagain',
      get description() {
        const enabled = mode.state();
        if (enabled === undefined) return 'Menunggu status Jagain.';
        return enabled
          ? 'Aktif. Jagain menilai pemanggilan tool baru lewat Liquid.'
          : 'Nonaktif. Tool baru memakai izin bawaan OpenCode.';
      },
      get children() {
        return createComponent(ui.Switch, {
          label: 'Pemeriksaan Jagain',
          hideLabel: true,
          get checked() { return mode.state() === true; },
          get disabled() { return saving() || mode.state() === undefined; },
          async onChange(enabled) {
            setSaving(true);
            try {
              await mode.setEnabled(enabled, { signal: ctx.signal });
            } catch {
              ctx.toast.show({ variant: 'error', title: 'Status Jagain gagal disimpan.' });
            } finally {
              setSaving(false);
            }
          },
        });
      },
    });
  };

  ctx.add(SettingsPage, {
    id: 'jagain',
    title: 'Jagain',
    entries: [{ id: 'jagain-enabled', title: 'Pemeriksaan Jagain', keywords: 'on off aktif nonaktif Liquid izin' }],
    render: () => createComponent(ui.SettingsLayout, {
      title: 'Jagain',
      get children() {
        return createComponent(ui.SettingsSection, {
          get children() { return createComponent(control, {}); },
        });
      },
    }),
  });
}

exports.default = Plugin.define({ setup, main });
