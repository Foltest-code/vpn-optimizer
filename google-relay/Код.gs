function doGet(e) {
  const parameters = (e && e.parameters) || {};
  const feed = parameters.feed;
  if (feed && (feed.length !== 1 || !['vless', 'xeovo'].includes(feed[0]))) {
    return ContentService.createTextOutput('Access denied');
  }

  const sources = {
    mihomo: ['ACCESS_KEY', 'PREMIER_CLASH_URL'],
    vless: ['VLESS_ACCESS_KEY', 'PREMIER_VLESS_URL'],
    xeovo: ['XEOVO_ACCESS_KEY', 'XEOVO_MIHOMO_URL'],
  };
  const [keyProperty, urlProperty] = sources[feed ? feed[0] : 'mihomo'];
  const properties = PropertiesService.getScriptProperties();
  const expectedKey = properties.getProperty(keyProperty);
  const keys = parameters.key;
  if (!expectedKey || !keys || keys.length !== 1 || !keysMatch_(keys[0], expectedKey)) {
    return ContentService.createTextOutput('Access denied');
  }

  const url = properties.getProperty(urlProperty);
  if (!url || !url.startsWith('https://')) {
    return ContentService.createTextOutput('Subscription unavailable');
  }

  try {
    const response = UrlFetchApp.fetch(url, {
      followRedirects: true,
      muteHttpExceptions: true,
    });
    if (response.getResponseCode() === 200) {
      return ContentService.createTextOutput(response.getContentText('UTF-8'));
    }
  } catch (error) {
    // Fetch errors can contain the subscription URL.
  }
  return ContentService.createTextOutput('Subscription unavailable');
}

function keysMatch_(actual, expected) {
  if (actual.length !== expected.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < expected.length; index++) {
    difference |= actual.charCodeAt(index) ^ expected.charCodeAt(index);
  }
  return difference === 0;
}
