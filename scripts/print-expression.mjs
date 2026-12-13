#!/usr/bin/env node
/** Prints the trap rule expression generated from config/trap-paths.json (paste it into the dashboard if you prefer). */
import { buildTrapExpression } from '../src/trap.mjs';
import { loadSpec } from './setup.mjs';

console.log(buildTrapExpression(loadSpec()));
