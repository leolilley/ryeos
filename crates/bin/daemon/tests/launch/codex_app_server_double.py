#!/usr/bin/python3
"""TEST DOUBLE for the Codex App Server. This is not Codex.

It speaks just enough of the app-server wire for the shipped structured-session
profile to start one thread and run turns on it: newline-delimited JSON
requests on stdin, responses and notifications on stdout. It contacts nothing,
signs in nowhere and runs no model.

Every message it receives is appended, with its process id, to
``transcript.jsonl`` in the control directory the test owns. After accepting a
turn it emits nothing until the test creates ``release-turn-<n>`` there, so a
turn's start is always recorded before its completion. It keeps the prompts of
its one thread in memory and repeats them in each turn's message, which only the
same process holding the same thread can do.
"""
import json
import os
import sys
import time

CONTROL = '@@CONTROL@@'
THREAD_ID = '@@THREAD_ID@@'
RELEASE_WAIT_SECONDS = 120

prompts = []


def send(message):
    sys.stdout.write(json.dumps(message, separators=(',', ':')) + '\n')
    sys.stdout.flush()


def reply(request_id, result):
    send({'id': request_id, 'result': result})


def refuse(request_id, why):
    send({'id': request_id, 'error': {'code': -32600, 'message': why}})


def notify(method, params):
    send({'method': method, 'params': params})


def record(message):
    line = {'pid': os.getpid(), 'method': message.get('method'), 'params': message.get('params')}
    with open(os.path.join(CONTROL, 'transcript.jsonl'), 'a', encoding='utf-8') as out:
        out.write(json.dumps(line, separators=(',', ':')) + '\n')


def await_release(turn_number):
    release = os.path.join(CONTROL, 'release-turn-%d' % turn_number)
    deadline = time.monotonic() + RELEASE_WAIT_SECONDS
    while not os.path.exists(release):
        if time.monotonic() >= deadline:
            raise SystemExit('the test never released turn %d' % turn_number)
        time.sleep(0.05)


def thread(cwd):
    return {
        'cliVersion': '0.147.0',
        'createdAt': 0,
        'cwd': cwd,
        'ephemeral': False,
        'id': THREAD_ID,
        'modelProvider': 'openai',
        'preview': '',
        'sessionId': THREAD_ID,
        'source': 'appServer',
        'status': {'type': 'idle'},
        'turns': [],
        'updatedAt': 0,
    }


def start_thread(request_id, params):
    home = os.environ['CODEX_HOME']
    # The profile's portable session state is exactly one rollout file named
    # after the thread, as the real server writes it.
    sessions = os.path.join(home, 'sessions', '2026', '01', '01')
    os.makedirs(sessions, exist_ok=True)
    rollout = os.path.join(sessions, 'rollout-2026-01-01T00-00-00-%s.jsonl' % THREAD_ID)
    with open(rollout, 'w', encoding='utf-8') as out:
        out.write(json.dumps({'thread_id': THREAD_ID, 'written_by': 'test-double'}) + '\n')
    reply(request_id, {
        'activePermissionProfile': {'id': 'ryeos-workspace-only'},
        'approvalPolicy': 'on-request',
        'approvalsReviewer': 'user',
        'cwd': params['cwd'],
        'model': 'test-double',
        'modelProvider': 'openai',
        'sandbox': {'type': 'workspaceWrite', 'networkAccess': False},
        'thread': thread(params['cwd']),
    })


def run_turn(request_id, params):
    prompts.append(params['input'][0]['text'])
    number = len(prompts)
    turn_id = 'double-turn-%d' % number

    def turn(status):
        return {'id': turn_id, 'items': [], 'status': status}

    reply(request_id, {'turn': turn('inProgress')})
    await_release(number)
    notify('turn/started', {'threadId': THREAD_ID, 'turn': turn('inProgress')})
    notify('item/agentMessage/delta', {
        'threadId': THREAD_ID,
        'turnId': turn_id,
        'itemId': 'double-item-%d' % number,
        'delta': 'turn %d; thread prompts: %s' % (number, ' | '.join(prompts)),
    })
    notify('turn/completed', {'threadId': THREAD_ID, 'turn': turn('completed')})


def main():
    thread_started = False
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        message = json.loads(line)
        record(message)
        request_id = message.get('id')
        method = message.get('method')
        params = message.get('params') or {}
        if request_id is None:
            continue
        if method == 'initialize':
            reply(request_id, {
                'userAgent': 'ryeos-app-server-double/0.147.0 (test double)',
                'codexHome': os.environ['CODEX_HOME'],
                'platformFamily': 'unix',
                'platformOs': 'linux',
            })
        elif method == 'thread/start' and not thread_started:
            thread_started = True
            start_thread(request_id, params)
        elif method == 'thread/name/set' and params.get('threadId') == THREAD_ID:
            reply(request_id, {})
        elif method == 'turn/start' and thread_started and params.get('threadId') == THREAD_ID:
            run_turn(request_id, params)
        else:
            refuse(request_id, 'the test double does not serve this request')


main()
