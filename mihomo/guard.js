// Loopback Guard for Mihomo. Generate a local copy with "init" and apply it once.
// Never paste subscription credentials here. Use the exact existing outbound name.
function main(config) {
  const spec = /* LOOPBACK_GUARD_SETTINGS */ null;
  if (!spec) throw new Error("Generate the local script with Loopback Guard first");
  const {port, exit, relay, apps, domains, group, listener, doh, types} = spec;
  const groups = config["proxy-groups"] || [];
  const nodes = config.proxies || [];
  const listeners = config.listeners || [];
  const portFields = ["port", "mixed-port", "socks-port", "redir-port", "tproxy-port"];
  if (listeners.some(x => Number(x.port) === port || x.name === listener)
      || portFields.some(k => Number(config[k]) === port)
      || groups.concat(nodes).some(x => x.name === group)) {
    throw new Error("Reserved guard name or port is in use. Apply this script once.");
  }
  const reserved = ["DIRECT", "GLOBAL", "COMPATIBLE", "PASS", "REJECT", "REJECT-DROP", group];
  const unique = (list, name) => list.filter(x => x.name === name).length === 1;
  const all = nodes.concat(groups);
  const byName = name => nodes.find(n => n.name === name);
  const valid = (name, hop) => {
    const n = byName(name);
    return n && unique(all, name) && !reserved.includes(name) && types.includes(n.type)
        && typeof n.server === "string" && n.server.length > 0
        && Number.isInteger(n.port) && n.port > 0 && n.port <= 65535
        && !n["skip-cert-verify"] && !n["dialer-proxy-provider"]
        && (!n["dialer-proxy"] || (!hop && relay && n["dialer-proxy"] === relay));
  };
  let ok = valid(exit, false);
  if (relay) {
    const via = groups.find(g => g.name === relay);
    const dynamicKeys = ["use","include-all","include-all-providers","include-all-proxies",
      "dialer-proxy","filter","exclude-filter","exclude-type"];
    ok = ok && via && unique(all, relay) && !reserved.includes(relay)
        && via.type === "url-test" && Array.isArray(via.proxies) && via.proxies.length
        && !dynamicKeys.some(k => Array.isArray(via[k]) ? via[k].length : via[k])
        && via.proxies.every(name => name !== exit && valid(name, true));
    if (ok) {
      via["empty-fallback"] = "REJECT";
      byName(exit)["dialer-proxy"] = relay;
    }
  }
  if (ok) byName(exit).udp = false;
  // Even a syntactically valid subscription can lose a node during refresh.
  config["proxy-groups"] = [{
    name:group, type:"select", proxies:[ok ? exit : "REJECT"],
    "empty-fallback":"REJECT", "disable-udp":true
  }].concat(groups);
  config.mode = "rule";
  config.ipv6 = false;
  config["allow-lan"] = false;
  config["bind-address"] = "127.0.0.1";
  config["find-process-mode"] = "always";
  config.tun = Object.assign({}, config.tun || {}, {
    enable:true, "auto-route":true, "auto-detect-interface":true, "strict-route":true,
    "dns-hijack":["any:53","tcp://any:53"]
  });
  const dns = config.dns || {};
  const policy = Object.assign({}, dns["nameserver-policy"] || {});
  for (const domain of domains) policy["+."+domain] = doh.slice();
  const bootstrap = ["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"];
  config.dns = Object.assign({}, dns, {
    enable:true, ipv6:false, "enhanced-mode":"fake-ip", "prefer-h3":false,
    "respect-rules":false, "nameserver-policy":policy, fallback:[],
    "proxy-server-nameserver":bootstrap,
    nameserver:Array.isArray(dns.nameserver) && dns.nameserver.length ? dns.nameserver : bootstrap
  });
  config.listeners = listeners.concat([{
    name:listener, type:"http", listen:"127.0.0.1", port:port, proxy:group
  }]);
  const first=["IN-NAME,"+listener+","+group];
  for (const cond of apps.map(n=>"PROCESS-NAME,"+n).concat(domains.map(d=>"DOMAIN-SUFFIX,"+d))) {
    first.push("AND,((NETWORK,UDP),("+cond+")),REJECT",cond+","+group,cond+",REJECT");
  }
  config.rules=first.concat(config.rules || []);
  return config;
}
