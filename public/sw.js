self.addEventListener("push", event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch {}
  const title = data.title || "تنبيه كارتلات الشو روم";
  const options = {
    body: data.body || "توجد كارتلة تجاوزت موعد الإرجاع.",
    icon: "/icon-192.png",
    badge: "/icon-192.png",
    tag: "showroom-overdue",
    renotify: true,
    data: { url: data.url || "/" }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || "/", self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of windows) {
      if (client.url.startsWith(self.location.origin) && "focus" in client) return client.focus();
    }
    if (clients.openWindow) return clients.openWindow(target);
  })());
});
