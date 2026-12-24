# ML-DSA passkeys for Algorand

An Algorand account controlled by a post-quantum passkey. The account is a LogicSig that approves a transaction only when one particular passkey has signed it with ML-DSA-44 or ML-DSA-65, using the AVM 14 opcode `mldsa_verify`.

**This is an experiment for FNet. Nobody has audited it. FNet can be reset at any time, which erases every account on it.**

Try it at https://mldsapasskeys.d13.co.

## What you need

A passkey provider that can sign with ML-DSA. Most can't yet, so the page also offers a key that needs no provider, described below.

- **Chrome's virtual authenticator** works, and is what the tests use (Chrome 157). In DevTools, choose More tools, then WebAuthn. Enable the virtual authenticator environment and add an authenticator that uses ctap2 and supports resident keys and user verification. Its passkeys disappear when you close DevTools.
- **1Password 8.12.44 or later** works only if 1Password has turned on ML-DSA for your account, with a feature flag called `core-dataSec-webauthnNewAlgorithms`. While it's off, saving the passkey fails with "1Password encountered a problem" (error 38, unsupported algorithm). It also can't create these passkeys on iOS or through macOS autofill. So far this has only been checked by running the passkey code from its Firefox extension 8.12.50.20 on its own: with the flag on, FNet's simulate accepted its signatures for both key sizes.

Without any of these, use a **browser key**. The page makes an ML-DSA key itself, keeps it in `localStorage`, and signs in the same form as a passkey. It is not a passkey: nothing protects the key, and nothing asks you before it signs. Use it only for testing.

## Keep the account file

The account's address is made from a small program that contains the passkey's public key. A passkey only reveals that key once, when it is created, and an ML-DSA signature doesn't reveal it either. The page therefore keeps the key and the program in the browser and downloads them as an account file. If you lose both, you lose the account, even though you still have the passkey. For a passkey account the file holds nothing secret. For a browser key account it holds the key itself, so anyone with the file can spend, and the page only downloads it when you ask.

A passkey also only works on the site it was made for. An account made on `localhost` can't be used on `mldsapasskeys.d13.co`, or the other way round.

## Run it

You need Node 22.19 or later, pnpm and, for the tests, Google Chrome. If Chrome isn't at `/usr/bin/google-chrome`, set `CHROME_PATH`.

```sh
pnpm install
pnpm demo        # the page, on localhost
pnpm test        # needs a connection to FNet
pnpm typecheck
```

Most tests send no real transactions. The few that do need an FNet account with at least 1 ALGO from the [dispenser](https://fnet-dispenser.algorand.tech/), and are skipped without one. They return what they don't spend, so a run costs about 0.02 ALGO. Put the account's mnemonic in `.env`, which git ignores:

```sh
FNET_MNEMONIC="word word word ..."
```

Then `pnpm test` includes the payment tests, and `pnpm smoke` sends a payment in a group and one alone for each key size.

Pushing to `main` deploys the page to mldsapasskeys.d13.co, through Cloudflare Workers Builds. That only builds the page, so run the tests before you push. Leave preview builds for other branches off: passkeys made on a preview address wouldn't work on the real one.

## Use it in code

```ts
import { compilePasskeyLogicSig } from './src/program.ts'
import { requiredFee, signWithPasskey } from './src/signing.ts'
import { createPasskey, getAssertion } from './src/webauthn.ts'

const account = await createPasskey('MLDSA44', location.hostname, 'My account')
const logicSig = await compilePasskeyLogicSig(algod, account)

const signer = { set: account.set, programLength: logicSig.logic.length }
const fee = requiredFee({ groupSize: 1, signers: [signer], minFee })
// Build `txn` from logicSig.address() with that flat fee, then:
const signed = await signWithPasskey({
  set: account.set,
  logicSig,
  txns: [txn],
  indexes: [0],
  minFee,
  getAssertion: (challenge) => getAssertion(account, challenge),
})
await algod.sendRawTransaction(signed.get(0)!).do()
```

In a group, pass the complete group as `txns` and the passkey's transactions as `indexes`. One passkey prompt approves the whole group, so `signWithPasskey` refuses a partial or reordered one. Show the user every transaction in it first.

Keep `logicSig.logic` along with the account: `serializeAccount({ ...account, program: logicSig.logic })` in `src/account.ts` turns both into an account file. A later version of the source or the assembler could give the same key a different address.

## Fees

FNet charges for large programs and arguments, so these transactions cost more than the minimum fee. With a minimum fee of 1,000 microALGO, the group must pay about this much in total. Program lengths differ slightly between keys, so use `requiredFee`. It leaves room for up to 512 bytes of client data after the challenge, because that length is only known once the passkey has signed.

| Transactions | ML-DSA-44 | ML-DSA-65 |
| --- | --- | --- |
| One | 1,247 | 1,400 |
| Two, one signed by a passkey | 2,102 | 2,200 |
| Three, two signed by a passkey | 3,303 | 3,600 |

## How it differs from Akita's version

This is derived from the `Secp256r1Passkey` LogicSig and its SDK in [akita-protocol/akita-sc](https://github.com/akita-protocol/akita-sc). Like the original, it requires the right site, a present and verified user, and a challenge equal to the group ID, or to the transaction ID when there is no group. The changes are:

- It verifies ML-DSA-44 or ML-DSA-65 instead of ECDSA on P-256.
- The program itself contains the start of the client data and checks what follows the challenge. The passkey must therefore have signed a `webauthn.get` request whose challenge is exactly the one checked. In the original, the caller supplies those parts.
- It is written in TEAL, because Puya has no `mldsa_verify` yet.
- The signing code adds a fee calculation for FNet's size-based fees.
- The signing code refuses a group that is incomplete or out of order.

The program places no limit on fees, rekeying or closing the account. The passkey's approval covers the whole transaction or group, so whatever asks for that approval has to be trusted, including the page you use.

The program is assembled by the algod node you connect to, and nothing here checks the result. Use a node you trust.

## License

Akita Business Source License, as for the original. See [LICENSE](LICENSE).
