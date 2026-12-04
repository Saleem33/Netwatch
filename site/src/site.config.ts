// Shared settings for the landing page AND the hidden admin page.
// Messages reach you in one of these ways. Pick ONE provider; leave its value empty = preview only.
//   'worker'    : your own contact-worker (see /contact-worker). REQUIRED for the support-ticket log + admin page.
//                 Paste the Worker URL as `endpoint`, e.g. 'https://netwatch-contact.YOURNAME.workers.dev'
//   'web3forms' : easiest email-only option. key from web3forms.com (public key, email stays at Web3Forms)
//   'formspree' : email-only. endpoint = your formspree.io form URL
export const CONTACT = { provider: 'worker', key: '', endpoint: '' } as { provider: string; key: string; endpoint: string };

export const CONTACT_ENDPOINT =
  CONTACT.provider === 'web3forms' ? (CONTACT.key ? 'https://api.web3forms.com/submit' : '') : CONTACT.endpoint;

// The ticket admin API exists only for the 'worker' provider.
export const ADMIN_API = CONTACT.provider === 'worker' ? CONTACT.endpoint.replace(/\/+$/, '') : '';

// ---------------------------------------------------------------------------------------------
// Downloads shown in the "Download NetWatch" section.
//  * Source zip: built by `python3 scripts/make-source-zip.py` into public/ (found + hashed automatically).
//  * Windows .exe: build it on Windows with build.bat, then EITHER copy NetWatch.exe into public/
//    (found + hashed automatically) OR host it elsewhere (e.g. a GitHub Release) and set exeUrl/exeSha256.
//    Until one of those is done the page shows "Windows app: coming soon".
const REPO = 'https://github.com/Saleem33/Netwatch';
export const DOWNLOADS = {
  repoUrl: REPO,
  // Built on GitHub's own Windows runners (see .github/workflows/build-exe.yml) and attached to the Release.
  exeUrl: REPO + '/releases/latest/download/NetWatch.exe',
  exeHashUrl: REPO + '/releases/latest/download/NetWatch.exe.sha256',
  srcUrl: REPO + '/releases/latest/download/netwatch-source.zip',
  releasesUrl: REPO + '/releases/latest',
};
