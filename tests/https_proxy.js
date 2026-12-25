// Puts https in front of the test server, and keeps the caller's address.
const tls = require('tls'), net = require('net'), fs = require('fs');
const [port, target] = process.argv.slice(2).map(Number);
tls.createServer({ key: fs.readFileSync('leaf.key'), cert: fs.readFileSync('leaf.pem') }, c => {
  const s = net.connect({ port: target, host: '127.0.0.1', localAddress: c.remoteAddress.replace('::ffff:', '') });
  c.pipe(s).pipe(c); c.on('error', () => s.destroy()); s.on('error', () => c.destroy());
}).on('tlsClientError', e => console.log(String(e))).on('secureConnection', c => console.log(c.getProtocol(), c.getCipher().name)).listen(port, '127.0.0.1');
