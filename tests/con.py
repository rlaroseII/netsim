"""A console on a netsim device, through a pty: send keys, read the screen text."""
import os, pty, select, time, re

class Console:
    def __init__(self, netsim, dev, env=None):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvpe(netsim, [netsim, 'console', dev], env or os.environ)
        self.buf = b''
        self.read(0.3)

    def read(self, wait=0.15):
        end = time.time() + wait
        out = b''
        while True:
            t = end - time.time()
            if t <= 0:
                break
            r, _, _ = select.select([self.fd], [], [], t)
            if r:
                try:
                    d = os.read(self.fd, 65536)
                except OSError:
                    break
                if not d:
                    break
                out += d
                end = max(end, time.time() + 0.08)
        self.buf += out
        return out.decode(errors='replace')

    def send(self, keys, wait=0.15):
        os.write(self.fd, keys.encode() if isinstance(keys, str) else keys)
        return self.read(wait)

    def line(self, text, wait=0.15):
        return self.send(text + '\r', wait)

    def close(self):
        try:
            os.write(self.fd, b'\x1d')
            time.sleep(0.1)
            os.close(self.fd)
            os.waitpid(self.pid, 0)
        except OSError:
            pass

def clean(s):
    """What a terminal would show: \\r\\n to \\n, backspaces applied per line."""
    s = s.replace('\r\n', '\n')
    out = []
    for line in s.split('\n'):
        cur, pos = [], 0
        for ch in line:
            if ch == '\b':
                pos = max(0, pos - 1)
            elif ch == '\r':
                pos = 0
            else:
                if pos < len(cur):
                    cur[pos] = ch
                else:
                    cur.append(ch)
                pos += 1
        out.append(''.join(cur).rstrip())
    return '\n'.join(out)
