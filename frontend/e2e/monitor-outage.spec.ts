import { expect, test, type WebSocketRoute } from '@playwright/test'

test('dashboard keeps the missing adapter selected and clears stale live rates', async ({page}) => {
  // Isolated UI fixtures exercise the production rendering and socket lifecycle.
  const adapter = {name: 'test-adapter', up: true, ipv4: [], ipv6: [], mac: null, mtu: 1500, speed_mbps: 1000}
  const sample = {ts: 1700000000, rx_bps: 3000000, tx_bps: 1000000, rx_bytes: 10, tx_bytes: 8, rx_packets: 1, tx_packets: 1}
  const healthy = {selected: adapter.name, status: 'collecting', message: '', interfaces: [adapter], latest: sample, series: [sample], interval: 1}
  let feed: WebSocketRoute | undefined
  await page.route('**/api/auth/me', route => route.fulfill({json: {username:'fixture'}}))
  await page.route('**/api/alerts', route => route.fulfill({json: {items:[]}}))
  await page.route('**/api/monitor', route => route.fulfill({json:healthy}))
  await page.routeWebSocket('**/api/live', ws => {feed = ws; ws.send(JSON.stringify(healthy))})
  await page.goto('/')
  const picker = page.getByLabel('监控网卡')
  const rate = page.locator('.metric').filter({has: page.getByText('下载速率', {exact:true})}).locator('.metric-value')
  await expect(rate).toContainText('3')
  feed!.send(JSON.stringify({...healthy, status:'error', message:'测试：计数器读取失败'}))
  await expect(page.getByText('测试：计数器读取失败')).toBeVisible()
  await expect(rate).toHaveText('— bit/s')
  feed!.send(JSON.stringify({...healthy, status:'offline', message:'测试：接口已移除', latest:null,
    series:[], interfaces:[{...adapter, name:'other-test-adapter'}]}))
  await expect(page.getByText('测试：接口已移除')).toBeVisible()
  await expect(picker).toHaveValue(adapter.name)
  feed!.send(JSON.stringify(healthy))
  await expect(rate).toContainText('3')
  feed!.close({code:1000, reason:'test disconnect'})
  await expect(rate).toHaveText('— bit/s')
})
