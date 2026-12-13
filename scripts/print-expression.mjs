#!/usr/bin/env node
/** Prints the two trap rule expressions generated from config/trap-paths.json. */
import { buildTrapExpressions } from '../src/trap.mjs';
import { loadSpec } from './setup.mjs';

const { ban, block } = buildTrapExpressions(loadSpec());
console.log(`honeypot_trap_ban:\n${ban}\n\nhoneypot_trap_block:\n${block}`);
