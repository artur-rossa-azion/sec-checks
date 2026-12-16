import { test } from 'node:test'
import assert from 'node:assert/strict'
import { percent, change } from '../public/format.js'

test('percent never overstates coverage', () => {
  assert.equal(percent(5850978 / 5851179), '99.9%', '99.997% is not 100%')
  assert.equal(percent(1), '100%')
  assert.equal(percent(0.998), '99.8%')
  assert.equal(percent(0.404), '40%')
  assert.equal(percent(0.003), '<1%', '0.3% is not 0%')
  assert.equal(percent(0), '0%')
  assert.equal(percent(null), '—')
})

test('change is signed and keeps small moves visible', () => {
  assert.equal(change(-0.12), '-12%')
  assert.equal(change(0.31), '+31%')
  assert.equal(change(0.004), '+<1%')
  assert.equal(change(1.5), '+150%')
  assert.equal(change(0), '±0%')
})
