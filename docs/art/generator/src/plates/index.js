// Registry of all borderless README vignettes (desktop and phone cut).

import { vDeterministic, vDeterministicPhone } from './v-deterministic.js';
import { vQuickstart, vQuickstartPhone } from './v-quickstart.js';
import { vCatches, vCatchesPhone } from './v-catches.js';
import { vInstall, vInstallPhone } from './v-install.js';
import { vGuardrails, vGuardrailsPhone } from './v-guardrails.js';

export const PLATES = [
  { name: 'v-deterministic', make: vDeterministic, bare: true },
  { name: 'v-deterministic-phone', make: vDeterministicPhone, bare: true },
  { name: 'v-quickstart', make: vQuickstart, bare: true },
  { name: 'v-quickstart-phone', make: vQuickstartPhone, bare: true },
  { name: 'v-catches', make: vCatches, bare: true },
  { name: 'v-catches-phone', make: vCatchesPhone, bare: true },
  { name: 'v-install', make: vInstall, bare: true },
  { name: 'v-install-phone', make: vInstallPhone, bare: true },
  { name: 'v-guardrails', make: vGuardrails, bare: true },
  { name: 'v-guardrails-phone', make: vGuardrailsPhone, bare: true },
];
