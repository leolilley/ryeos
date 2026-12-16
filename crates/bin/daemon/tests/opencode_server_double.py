#!/usr/bin/python3
"""TEST DOUBLE for the OpenCode server. This is not OpenCode.

It serves just enough of the server's HTTP and event-stream surface for the
shipped structured-session profile to create one session and run prompts on
it. It contacts nothing, signs in nowhere and runs no model. It touches no
file: the worker runs in an enforced isolation view where the test owns no
directory, so everything the test needs is read back from the events the
bridge records.

It keeps the prompts of its one session in memory and repeats them in each
turn's message, which only the same process holding the same session can do.
"""
import base64
import json
import os
import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSION_ID = '@@SESSION_ID@@'

EXPECTED = 'Basic ' + base64.b64encode(
    ('%s:%s' % (
        os.environ['OPENCODE_SERVER_USERNAME'],
        os.environ['OPENCODE_SERVER_PASSWORD'],
    )).encode()
).decode()

prompts = []
events = queue.Queue()
state = {'session_created': False}
lock = threading.Lock()


def session(directory):
    now = int(time.time() * 1000)
    return {
        'id': SESSION_ID,
        'slug': 'double',
        'projectID': 'double-project',
        'directory': directory,
        'title': 'RyeOS hosted session',
        'version': '1.18.30',
        'time': {'created': now, 'updated': now},
    }


event_counter = [0]


def emit(event_type, properties):
    # Every event of the real server carries an `evt_` id; the bridge checks
    # the ignored ones against their whole envelope.
    event_counter[0] += 1
    events.put({
        'id': 'evt_double%06d' % event_counter[0],
        'type': event_type,
        'properties': properties,
    })


def run_turn(number, text):
    now = int(time.time() * 1000)
    emit('session.next.prompted', {
        'timestamp': now,
        'sessionID': SESSION_ID,
        'messageID': 'msg_double%d' % number,
        'prompt': {'text': text},
        'delivery': 'steer',
    })
    emit('session.next.text.delta', {
        'timestamp': now,
        'sessionID': SESSION_ID,
        'assistantMessageID': 'msg_doubleanswer%d' % number,
        'textID': 'double-text-%d' % number,
        'delta': 'turn %d; session prompts: %s' % (number, ' | '.join(prompts)),
    })
    emit('session.idle', {'sessionID': SESSION_ID})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def authorized(self):
        if self.headers.get('Authorization') != EXPECTED:
            self.send_error(401)
            return False
        return True

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        if 'chunked' in (self.headers.get('Transfer-Encoding') or '').lower():
            raw = b''
            while True:
                size = int(self.rfile.readline().split(b';')[0].strip() or b'0', 16)
                if size == 0:
                    self.rfile.readline()
                    break
                raw += self.rfile.read(size)
                self.rfile.readline()
        else:
            length = int(self.headers.get('Content-Length') or 0)
            raw = self.rfile.read(length) if length else b''
        return json.loads(raw) if raw else {}

    def trace(self):
        # Refused events are recorded with their type, so the worker's
        # requests show up in the chain's events (the only channel out).
        if self.path == '/global/health':
            return
        emit('double.saw.%s.%s' % (self.command, self.path.replace('/', '_')[:100]), {})

    def fail(self, error):
        # The only channel out of the isolated worker is the event stream: an
        # event of an unknown type is refused by the bridge and recorded with
        # its type, so a failure here names itself in the chain's events.
        emit('double.failed.' + repr(error)[:160].replace(' ', '_'), {})
        self.send_error(500)

    def do_GET(self):
        try:
            self.do_GET_inner()
        except Exception as error:
            self.fail(error)

    def do_GET_inner(self):
        self.trace()
        if not self.authorized():
            return
        if self.path == '/global/health':
            self.reply(200, {'healthy': True, 'version': '1.18.30'})
        elif self.path == '/event':
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.end_headers()
            self.wfile.write(b'data: {"id":"evt_doubleconnected","type":"server.connected","properties":{}}\n\n')
            self.wfile.flush()
            while True:
                event = events.get()
                self.wfile.write(('data: %s\n\n' % json.dumps(event, separators=(',', ':'))).encode())
                self.wfile.flush()
        elif self.path == '/session/' + SESSION_ID and state['session_created']:
                self.reply(200, session('/'))
        else:
            self.send_error(404)

    def do_POST(self):
        try:
            self.do_POST_inner()
        except Exception as error:
            self.fail(error)

    def do_POST_inner(self):
        self.trace()
        if not self.authorized():
            return
        body = self.read_body()
        with lock:
            if self.path == '/session' and not state['session_created']:
                state['session_created'] = True
                self.reply(200, session(body.get('directory') or '/'))
            elif self.path == '/session/%s/prompt_async' % SESSION_ID and state['session_created']:
                text = body['parts'][0]['text']
                prompts.append(text)
                number = len(prompts)
                threading.Thread(target=run_turn, args=(number, text), daemon=True).start()
                self.reply(200, session('/'))
            else:
                self.send_error(404)

    def do_PATCH(self):
        try:
            self.do_PATCH_inner()
        except Exception as error:
            self.fail(error)

    def do_PATCH_inner(self):
        self.trace()
        if not self.authorized():
            return
        body = self.read_body()
        if self.path == '/session/' + SESSION_ID and state['session_created']:
            self.reply(200, session('/'))
        else:
            self.send_error(404)


server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
sys.stdout.write('opencode server listening on http://127.0.0.1:%d\n' % server.server_port)
sys.stdout.flush()
server.serve_forever()
