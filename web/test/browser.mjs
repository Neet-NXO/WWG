import { chromium } from 'playwright';

/** 先用 Playwright 自带的浏览器，没有就用机器上装好的 Chrome。 */
export async function launch() {
  try {
    return await chromium.launch();
  } catch (first) {
    try {
      return await chromium.launch({ channel: 'chrome' });
    } catch {
      throw first;
    }
  }
}
