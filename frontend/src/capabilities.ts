import type { ContainmentOperation, RecoveryOperation } from './types';
export type NumericLimit = { type: 'integer' | 'number'; minimum?: number; exclusiveMinimum?: number; maximum: number };
export type TimingLimits = Record<string, NumericLimit>;
const timingFields: Record<string, string[]> = {
  ContainmentTiming: ['tick_seconds', 'horizon_ticks', 'observation_lag_ticks', 'max_belief_states'],
  RecoveryTiming: ['deadline_ticks', 'sessions_valid_through_tick'],
  DelayInterval: ['min_ticks', 'max_ticks'],
};

export function readTimingLimits(schemas: unknown): TimingLimits {
  const models = schemas as Record<string, {properties?: Record<string, NumericLimit>}> | undefined;
  const result: TimingLimits = {};
  for (const [model, fields] of Object.entries(timingFields)) for (const name of fields) {
    const field = models?.[model]?.properties?.[name];
    const lower = field?.minimum ?? field?.exclusiveMinimum;
    if (!field || !['integer', 'number'].includes(field.type) || !Number.isFinite(lower) ||
        !Number.isFinite(field.maximum) || lower! > field.maximum ||
        (field.minimum !== undefined && field.exclusiveMinimum !== undefined) ||
        (field.exclusiveMinimum !== undefined && lower === field.maximum) ||
        (field.type === 'integer' && ![lower, field.maximum].every(Number.isInteger))) {
      throw new Error('The server returned unsupported timing capabilities.');
    }
    result[`${model}.${name}`] = field;
  }
  return result;
}

export function timingNumber(limits: TimingLimits | undefined, key: string, label: string, raw: string): number {
  const field = limits?.[key];
  if (!field) throw new Error('Timing capabilities must load before submitting.');
  const value = Number(raw);
  if (!raw.trim() || !Number.isFinite(value) || value > field.maximum ||
      (field.minimum !== undefined && value < field.minimum) ||
      (field.exclusiveMinimum !== undefined && value <= field.exclusiveMinimum) ||
      (field.type === 'integer' && !Number.isInteger(value))) {
    throw new Error(`${label} must be ${field.type === 'integer' ? 'an integer' : 'a number'} ${field.minimum !== undefined ? `at least ${field.minimum}` : `greater than ${field.exclusiveMinimum}`} and at most ${field.maximum}.`);
  }
  return value;
}

export function timingInput(limits: TimingLimits | undefined, key: string) {
  const field = limits?.[key];
  // HTML has no exclusive minimum; timingNumber enforces it on submission.
  return {min: field?.minimum ?? field?.exclusiveMinimum, max: field?.maximum,
    step: field?.type === 'integer' ? 1 : 'any', disabled: !field};
}

export function readOperationChoices(schemas: unknown): {containment: ContainmentOperation[]; recovery: RecoveryOperation[]} {
  const models = schemas as Record<string, {properties?: {operation_delays?: {propertyNames?: {enum?: unknown}}}}> | undefined;
  function choices(model: string): string[] {
    const values = models?.[model]?.properties?.operation_delays?.propertyNames?.enum;
    if (!Array.isArray(values) || !values.length ||
        values.some(value => typeof value !== 'string' || !/^[a-z][a-z0-9-]*:[A-Za-z][A-Za-z0-9]*$/.test(value)) ||
        new Set(values).size !== values.length) {
      throw new Error('The server returned unsupported operation capabilities.');
    }
    return [...values];
  }
  // These wire types describe the current API. Runtime choices come solely from
  // its authenticated schema; the form does not interpret operation semantics.
  return {containment: choices('ContainmentTiming') as ContainmentOperation[],
    recovery: choices('RecoveryTiming') as RecoveryOperation[]};
}

export function emptyOperationDelays(operations: readonly string[]): Record<string, {min: string; max: string}> {
  return Object.fromEntries(operations.map(operation => [operation, {min: '', max: ''}]));
}


type Constraint = NumericLimit & {minLength?: number; maxLength?: number; minItems?: number; maxItems?: number; anyOf?: Constraint[]; additionalProperties?: Constraint};
export type ContractLimits = {numeric: TimingLimits; text: Record<string, {minLength: number; maxLength: number}>; lists: Record<string, {minItems: number; maxItems: number}>};
export function readContractLimits(schemas: unknown): ContractLimits {
  const models = schemas as Record<string, {properties?: Record<string, Constraint>}> | undefined;
  const result: ContractLimits = {numeric: {}, text: {}, lists: {}};
  const field = (model: string, name: string) => {
    const value = models?.[model]?.properties?.[name];
    if (!value) throw new Error('The server returned incomplete contract capabilities.');
    return value;
  };
  for (const [key, model, name] of [['rpo', 'ContractBody', 'rpo_minutes'], ['rto', 'ContractBody', 'rto_minutes'], ['measured', 'Validation', 'measured_restore_minutes'], ['repair', 'Validation', 'repair_step_minutes']]) {
    const original = field(model, name);
    const value = key === 'repair' ? original.additionalProperties : original.anyOf?.find(v => v.type === 'integer' || v.type === 'number') ?? original;
    const lower = value?.minimum ?? value?.exclusiveMinimum;
    if (!value || !['integer', 'number'].includes(value.type) || !Number.isFinite(lower) || !Number.isFinite(value.maximum) || lower! >= value.maximum) throw new Error('The server returned invalid contract numeric limits.');
    result.numeric[key] = value;
  }
  for (const [key, model, name] of [['name', 'ContractBody', 'name'], ['description', 'Validation', 'description'], ['artifact', 'Validation', 'artifact_reference']]) {
    const original = field(model, name), value = original.anyOf?.find(v => (v.type as string) === 'string') ?? original;
    const min = value.minLength ?? 0, max = value.maxLength;
    if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max! < min) throw new Error('The server returned invalid contract text limits.');
    result.text[key] = {minLength: min, maxLength: max!};
  }
  for (const name of ['backup_ids', 'required_key_ids', 'required_operations']) {
    const value = field('ContractBody', name), min = value.minItems ?? 0, max = value.maxItems;
    if (!Number.isInteger(min) || !Number.isInteger(max) || min < 0 || max! < min) throw new Error('The server returned invalid contract collection limits.');
    result.lists[name] = {minItems: min, maxItems: max!};
  }
  return result;
}
export function checkContractCount(limits: ContractLimits | undefined, key: string, count: number) {
  const field = limits?.lists[key];
  if (!field) throw new Error('Contract capabilities must load before saving.');
  if (count < field.minItems || count > field.maxItems) throw new Error(`${key.replaceAll('_', ' ')} must contain between ${field.minItems} and ${field.maxItems} entries.`);
}

export function readEnumChoices(schema: unknown): string[] {
  const field = schema as {enum?: unknown; const?: unknown; anyOf?: unknown[]};
  if (Array.isArray(field?.anyOf)) return [...new Set(field.anyOf.flatMap(readEnumChoices))];
  const values = field?.enum ?? (typeof field?.const === 'string' ? [field.const] : undefined);
  if (!Array.isArray(values) || !values.length || values.some(value => typeof value !== 'string' || !value.trim()) || new Set(values).size !== values.length) throw new Error('The server returned invalid choice capabilities.');
  return [...values];
}
export function readTimingChoices(schemas: unknown) {
  const models = schemas as Record<string, {properties?: Record<string, {items?: unknown}>}> | undefined;
  const choices = (model: string, name: string) => readEnumChoices(models?.[model]?.properties?.[name]?.items);
  return {observations: choices('ContainmentTiming', 'observation_fields'),
    recoveryObservations: choices('RecoveryTiming', 'observation_fields'),
    restoreOutcomes: choices('RecoveryTiming', 'restore_outcomes'),
    validationOutcomes: choices('RecoveryTiming', 'validation_outcomes')};
}

export type TimingFormConstraints = {
  lists: Record<string, {minimum: number; maximum: number}>;
  text: Record<string, {minimum: number; maximum: number}>;
  safety: {choices: string[]; default: string};
};
export function readTimingFormConstraints(schemas: unknown): TimingFormConstraints {
  const models = schemas as Record<string, {properties?: Record<string, Record<string, unknown>>}>;
  const result: TimingFormConstraints = {lists: {}, text: {}, safety: {choices: [], default: ''}};
  for (const [model, names] of Object.entries({ContainmentTiming: ['initial_attacker_role_arns', 'observation_fields'],
    RecoveryTiming: ['observation_fields', 'restore_outcomes', 'validation_outcomes']})) {
    for (const name of names) {
      const field = models?.[model]?.properties?.[name];
      const minimum = field?.minItems, maximum = field?.maxItems;
      if (field?.type !== 'array' || !Number.isInteger(minimum) || !Number.isInteger(maximum) ||
          (minimum as number) < 0 || (maximum as number) < (minimum as number)) throw new Error('Invalid timing collection capabilities.');
      result.lists[`${model}.${name}`] = {minimum: minimum as number, maximum: maximum as number};
    }
    const field = models?.[model]?.properties?.assumptions_reference;
    const minimum = field?.minLength, maximum = field?.maxLength;
    if (field?.type !== 'string' || !Number.isInteger(minimum) || !Number.isInteger(maximum) ||
        (minimum as number) < 0 || (maximum as number) < (minimum as number)) throw new Error('Invalid timing reference capabilities.');
    result.text[model] = {minimum: minimum as number, maximum: maximum as number};
  }
  const safety = models?.ContainmentTiming?.properties?.recovery_containment;
  const choices = readEnumChoices(safety);
  if (typeof safety?.default !== 'string' || !choices.includes(safety.default)) throw new Error('Invalid recovery safety default.');
  result.safety = {choices, default: safety.default};
  return result;
}
export function checkTimingSize(limits: TimingFormConstraints | undefined, group: 'lists' | 'text', key: string, size: number) {
  const field = limits?.[group][key];
  if (!field) throw new Error('Timing capabilities must load before submitting.');
  if (size < field.minimum || size > field.maximum) throw new Error(`${key}: length must be between ${field.minimum} and ${field.maximum}.`);
}
