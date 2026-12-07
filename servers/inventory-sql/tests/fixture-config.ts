// Inventory config matching fixture.sql (synthetic).
import { inventoryConfigSchema, type InventoryConfig } from '../src/config.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';

export function fixtureConfig(common: CommonConfig, passwordFile: string): InventoryConfig {
  return inventoryConfigSchema.parse({
    common,
    database: { host: '127.0.0.1', database: 'inv', user: 'ops_ro', passwordFile, ssl: { mode: 'disable' } },
    schema: 'inv',
    views: {
      vms: {
        object: 'v_vms', label: 'Virtual machines', key: 'vm_id', identityField: 'uuid',
        fields: { vm_id: 'string', vm_name: 'string', ip: 'ip', power_state: 'string', cluster: 'string', cpu: 'number', last_seen: 'date', scope: 'string', secret_note: 'string', uuid: 'string' },
        hiddenFields: ['secret_note', 'scope', 'uuid'],
        nameFields: ['vm_name'], ipFields: ['ip'],
        freshness: { field: 'last_seen', staleDays: 3 },
        sync: { object: 'sync_status', rowScopeField: 'scope', scopeField: 'scope', stateField: 'last_state', completedAtField: 'last_complete_at', activeField: 'active', withinDays: 3 },
      },
      hosts: {
        object: 'v_hosts', label: 'Hosts', key: 'host_id', identityField: 'uuid',
        fields: { host_id: 'string', hostname: 'string', mgmt_ip: 'ip', platform: 'string', last_seen: 'date', uuid: 'string' },
        hiddenFields: ['uuid'],
        nameFields: ['hostname'], ipFields: ['mgmt_ip'], declaredCompleteness: 'full',
      },
    },
    relations: {
      host_bmc: { object: 'host_bmc', label: 'Host management controllers', key: 'bmc_ip', fields: { host_id: 'string', hostname: 'string', bmc_ip: 'ip' }, subjectNameFields: ['hostname'], subjectIpFields: ['bmc_ip'], rule: 'one row per host and controller address' },
    },
    history: {
      object: 'vm_host_history', label: 'Daily VM placement history', guestKeyField: 'vm_id', guestNameFields: ['vm_name'], guestIpFields: ['vm_ip'],
      hostKeyField: 'host_id', hostNameFields: ['host_name'], fromField: 'first_seen_at', toField: 'last_seen_at', basis: 'sampled once a day',
    },
    limits: { defaultRows: 5, maxRows: 10 },
  });
}
