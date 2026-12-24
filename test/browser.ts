import puppeteer, { type Browser, type CDPSession, type Page } from 'puppeteer-core'

export const launchBrowser = (): Promise<Browser> =>
  puppeteer.launch({ executablePath: process.env.CHROME_PATH ?? '/usr/bin/google-chrome', headless: true })

/** Gives a page a virtual authenticator that approves every request as a verified user. */
export async function addAuthenticator(page: Page): Promise<CDPSession> {
  const cdp = await page.createCDPSession()
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      ctap2Version: 'ctap2_1',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  })
  return cdp
}
