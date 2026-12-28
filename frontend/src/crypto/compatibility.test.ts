/**
 * Data written by an older build must stay readable.
 *
 * The other crypto tests encrypt and decrypt with the same build, so they still
 * pass when a format or library change locks users out of their history. This
 * file reads values saved by an earlier build instead.
 *
 * If a test here fails, existing users would lose access. Fix the code or add a
 * migration; do not regenerate these values to make the test pass.
 */
import { describe, expect, it } from 'vitest'

import {
  decryptReceived,
  decryptSent,
  deriveAuthSecret,
  safetyNumber,
  unwrapSecretKey,
  type WrappedKey,
} from './index'

// Saved with libsodium-wrappers 0.8.4 and the production PBKDF2 work factor.
// These are throwaway identities; the password protects nothing real.
const SAVED = {
  username: 'alice',
  password: 'fixture only: four plain words 42',
  authSecret: 'FYGHfZJOMJmy9fCxW+M7XrArc9y0Qv70SuKBJ2ev91U=',
  alice: {
    publicKey: 'wM+6T4wjPZJS0OBeI23Rt0Ky51yB2pycC+UKt1xLGXg=',
    wrappedKey: {
      v: 1,
      kdf: 'pbkdf2-sha256',
      iterations: 600000,
      salt: 'wIA/daF8IaBopv4Ef4PLGg==',
      iv: 'BpBbG9abCc5JpNlQ',
      ciphertext: '/gntfbRaK94SeyIypXmBlyQ73FNHgXygqsYJMjhPKAyuu+fJ3klp43OzrwLQLRJ9',
    } satisfies WrappedKey,
  },
  bob: {
    publicKey: 'aAOTu5ALLUWU/vy2Tp2ojQJtqLy0/pllXR60ms1n5C4=',
    wrappedKey: {
      v: 1,
      kdf: 'pbkdf2-sha256',
      iterations: 600000,
      salt: 'SlwzRAIRMr2PNnllAkiBTA==',
      iv: 'JueKlHzTTNbX31hz',
      ciphertext: 'jcAK54JSNEoiJea1bLjIorrCW9Oai+FqvW8E2dIqy5EGQt5lYlKiUQj7XzvLcq7o',
    } satisfies WrappedKey,
  },
  message: {
    clientMessageId: '3f0c7b0e-5d0a-4d57-9a55-0c7f4b1d2e60',
    plaintext: 'Written before the upgrade: héllo, 你好 👋',
    nonce: 'WevmiVltK5LmBtX0sFzJCZP0/ZuOwc9/',
    ciphertext:
      'F4N02SvStmqP0mO+bKVtaIXyyYVm/Izcrg3tquAV7U0ntMy2Iv2H+rQDN/Asy0cKAR6d+OoB4mh7V/jC588gCiG7w0vLKrQ2ELoHzmB5zXKvJy+oYXn4qsclAVmlBqEfvii/ynN3FjDKUQiIPyx9veyX5j948479laNqLID7uTuhCajEc0GTynNwgby6DbQZN/vdt8Wzzm9w/3AEGA+IAChybBI0bQOE6df5fPHI+lwGQEQSphQAo1W30FCv1kKHag/KnBVHrEHOWFZfr/34sezDng56YZxPJ9ejAjAWsR9e7GcKmeQ3QuXZN0vqZazQp3WujWdCJQci',
  },
  safetyNumber:
    '84511 83443 69752 26892 20464 56278 44126 73815 77815 08322 21241 84736',
}

const { alice, bob, message, password } = SAVED

describe('data saved by an older build', () => {
  it('derives the same auth secret, so an existing account can sign in', async () => {
    expect(await deriveAuthSecret(password, SAVED.username)).toBe(
      SAVED.authSecret,
    )
  })

  it('lets the recipient unlock their key and read an old message', async () => {
    const recipientSecretKey = await unwrapSecretKey(
      bob.wrappedKey,
      bob.publicKey,
      password,
    )

    const opened = await decryptReceived({
      nonce: message.nonce,
      ciphertext: message.ciphertext,
      clientMessageId: message.clientMessageId,
      senderPublicKey: alice.publicKey,
      recipientPublicKey: bob.publicKey,
      recipientSecretKey,
    })

    expect(opened.plaintext).toBe(message.plaintext)
  })

  it('lets the sender unlock their key and read their own old message', async () => {
    const senderSecretKey = await unwrapSecretKey(
      alice.wrappedKey,
      alice.publicKey,
      password,
    )

    const opened = await decryptSent({
      nonce: message.nonce,
      ciphertext: message.ciphertext,
      clientMessageId: message.clientMessageId,
      recipientPublicKey: bob.publicKey,
      senderPublicKey: alice.publicKey,
      senderSecretKey,
    })

    expect(opened.plaintext).toBe(message.plaintext)
  })

  it('shows the same safety number, so verified contacts still match', async () => {
    expect(await safetyNumber(alice.publicKey, bob.publicKey)).toBe(
      SAVED.safetyNumber,
    )
  })
})
