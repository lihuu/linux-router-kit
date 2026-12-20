const payload = JSON.parse($response.body);
const items = payload?.items ?? [];
payload.items = items.filter((item) => !item?.is_ad);
$done({ body: JSON.stringify(payload) });
