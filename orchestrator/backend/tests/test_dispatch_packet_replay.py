"""A dispatch retry may recover the same capture, never create a second worker."""
from tests.test_dispatch_client_binding_api import BASE, _seed


def test_exact_packet_registration_retry_is_inspection_not_launch(client, isolate_settings):
    _seed(client, isolate_settings['engagements_dir'])
    body = {'agent_id': 'acme-retry', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme boundary',
            'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': {'authorized_phase': 'hunt'},
                              'rendered_prompt': 'agent_id: acme-retry\nAcme assignment'}}
    first = client.post(f'{BASE}/dispatches', json=body)
    assert first.status_code == 201, first.text
    repeated = client.post(f'{BASE}/dispatches', json=body)
    assert repeated.status_code == 201, repeated.text
    assert repeated.json()['id'] == first.json()['id']
    assert repeated.json()['launch_required'] is False
    assert repeated.json()['idempotent_replay'] is True
    changed = {**body, 'task': 'Changed assignment'}
    conflict = client.post(f'{BASE}/dispatches', json=changed)
    assert conflict.status_code == 409, conflict.text


def test_terminal_capture_never_authorizes_a_native_launch(client, isolate_settings):
    _seed(client, isolate_settings['engagements_dir'])
    response = client.post(f'{BASE}/dispatches', json={
        'agent_id': 'acme-history', 'agent_role': 'vulnerability-analyst', 'status': 'completed',
        'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': {}, 'rendered_prompt': 'Historical assignment'},
    })
    assert response.status_code == 201, response.text
    assert response.json()['launch_required'] is False


def test_released_proof_work_requires_a_fresh_dispatch_identity(client, isolate_settings):
    from tests.test_proof_work_api import BASE as proof_base, seed, prepare, claim
    seed(client, isolate_settings)
    work = prepare(client)
    assert claim(client, work).status_code == 200
    assert client.patch(f'{proof_base}/dispatches/PROOF-1', json={'status': 'aborted'}).status_code == 200
    released = client.post(f'{proof_base}/proof-work/{work["id"]}/release', json={'reason': 'Observed native return; no execution remains'})
    assert released.status_code == 200, released.text
    repeated = claim(client, work)
    assert repeated.status_code == 409, repeated.text
    current = client.get(f'{proof_base}/proof-work/{work["id"]}').json()
    assert current['owner_dispatch_id'] is None
    fresh = claim(client, work, 'PROOF-2')
    assert fresh.status_code == 200, fresh.text
    assert fresh.json()['launch_required'] is True


def test_saved_variant_dispatch_replays_after_current_parent_scope_changes(client, isolate_settings):
    from tests.test_code_analysis_api import write_engagement, _create_repo, _create_files, _create_code_parent_finding
    key = '2026-10-23-acme-variant-replay'
    write_engagement(isolate_settings['engagements_dir'], key)
    repo = _create_repo(client, key, repo_key='acme-variant-replay')
    _create_files(client, key, int(repo['id']))
    _create_code_parent_finding(client, key, int(repo['id']), slug='AC-001')
    endpoint = f'/engagements/{key}/assessment/dispatches'
    body = {'agent_id': 'acme-variant', 'agent_role': 'code-variant-hunter', 'task': 'Review the registered Acme root scope',
            'finding_slugs': ['AC-001'], 'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': {}, 'rendered_prompt': 'Captured original Acme assignment'}}
    first = client.post(endpoint, json=body)
    assert first.status_code == 201, first.text
    _create_code_parent_finding(client, key, int(repo['id']), slug='AC-002')
    replay = client.post(endpoint, json=body)
    assert replay.status_code == 201, replay.text
    assert replay.json()['id'] == first.json()['id']
    assert replay.json()['launch_required'] is False
    changed = client.post(endpoint, json={**body, 'agent_id': 'acme-new-worker'})
    assert changed.status_code == 409, changed.text


def test_a_retry_replays_when_only_live_ledger_text_in_the_prompt_moved(client, isolate_settings):
    """The rendered prompt quotes live state (the finding total, the queue
    manifest) that moves between attempts; the registration inputs did not, so
    the retry is the same registration and replays its captured packet."""
    _seed(client, isolate_settings['engagements_dir'])
    context = {'authorized_phase': 'hunt', 'queue_item_ids': [3]}
    body = {'agent_id': 'acme-wave', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme orders',
            'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': context,
                              'rendered_prompt': 'Backend finding ledger: 4 recorded finding(s)'}}
    first = client.post(f'{BASE}/dispatches', json=body)
    assert first.status_code == 201, first.text
    moved = {**body, 'prompt_packet': {**body['prompt_packet'],
                                       'rendered_prompt': 'Backend finding ledger: 5 recorded finding(s)'}}
    retry = client.post(f'{BASE}/dispatches', json=moved)
    assert retry.status_code == 201, retry.text
    assert retry.json()['idempotent_replay'] is True
    assert retry.json()['launch_required'] is False
    # The captured packet stands; the retry does not replace it.
    assert retry.json()['prompt_packet']['rendered_prompt'] == body['prompt_packet']['rendered_prompt']


def test_a_conflicting_retry_names_what_differs_and_the_existing_row(client, isolate_settings):
    _seed(client, isolate_settings['engagements_dir'])
    body = {'agent_id': 'acme-conflict', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme orders',
            'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': {'authorized_phase': 'hunt'},
                              'rendered_prompt': 'Acme assignment'}}
    first = client.post(f'{BASE}/dispatches', json=body)
    assert first.status_code == 201, first.text
    changed = {**body, 'task': 'Investigate Acme invoices',
               'prompt_packet': {**body['prompt_packet'], 'context': {'authorized_phase': 'consume-test'}}}

    conflict = client.post(f'{BASE}/dispatches', json=changed)

    assert conflict.status_code == 409, conflict.text
    detail = conflict.json()['detail']
    assert f"dispatch id {first.json()['id']}" in detail
    assert "status in-progress" in detail
    assert "task" in detail and "prompt_packet.context.authorized_phase" in detail
    assert "has a captured packet" in detail
    assert "vigil assess fetch dispatches/acme-conflict/prompt-packet" in detail
    assert "--agent-id" in detail


def test_a_conflicting_retry_on_a_row_without_a_packet_says_it_cannot_be_recovered(
    client, isolate_settings
):
    _seed(client, isolate_settings['engagements_dir'])
    bare = client.post(f'{BASE}/dispatches', json={
        'agent_id': 'acme-bare', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme orders'})
    assert bare.status_code == 201, bare.text

    conflict = client.post(f'{BASE}/dispatches', json={
        'agent_id': 'acme-bare', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme orders',
        'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': {}, 'rendered_prompt': 'Acme assignment'}})

    assert conflict.status_code == 409, conflict.text
    detail = conflict.json()['detail']
    assert "no captured packet" in detail
    assert "vigil assess agent close acme-bare --status failed" in detail


def test_a_numeric_dispatch_id_lookup_points_at_the_agent_id(client, isolate_settings):
    """Receipts print the numeric dispatch_id, but dispatch reads key on agent_id;
    a 404 for an all-digit id names the agent_id that row carries."""
    _seed(client, isolate_settings['engagements_dir'])
    created = client.post(f'{BASE}/dispatches', json={
        'agent_id': 'acme-numbered', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme'})
    assert created.status_code == 201, created.text
    dispatch_id = created.json()['id']

    missing = client.get(f'{BASE}/dispatches/{dispatch_id}')

    assert missing.status_code == 404, missing.text
    detail = missing.json()['detail']
    assert "agent_id" in detail
    assert f"dispatch id {dispatch_id} is agent_id 'acme-numbered'" in detail
    assert "vigil assess fetch dispatches/acme-numbered" in detail

    unknown = client.get(f'{BASE}/dispatches/{dispatch_id + 100}')
    assert unknown.status_code == 404
    assert "by agent_id" in unknown.json()['detail']
    assert "vigil assess agent list" in unknown.json()['detail']


def test_an_exact_retry_of_a_row_under_an_earlier_digest_names_a_recovery_that_works(
    client, isolate_settings
):
    """A row whose stored digest predates the current one never replays, so the
    409 must not tell the caller to rerun the same inputs."""
    import json

    from app import db as db_module

    _seed(client, isolate_settings['engagements_dir'])
    body = {'agent_id': 'acme-legacy', 'agent_role': 'vulnerability-analyst', 'task': 'Investigate Acme orders',
            'prompt_packet': {'schema': 'dispatch-prompt/v1', 'context': {'authorized_phase': 'hunt'},
                              'rendered_prompt': 'Acme assignment'}}
    first = client.post(f'{BASE}/dispatches', json=body)
    assert first.status_code == 201, first.text
    with db_module.get_connection() as connection:
        saved = connection.execute(
            'SELECT context_json FROM assessment_dispatch_prompt_packets WHERE dispatch_id = ?',
            (first.json()['id'],),
        ).fetchone()
        context = {**json.loads(saved['context_json']), '_registration_sha256': 'a' * 64}
        connection.execute(
            'UPDATE assessment_dispatch_prompt_packets SET context_json = ? WHERE dispatch_id = ?',
            (json.dumps(context), first.json()['id']),
        )

    conflict = client.post(f'{BASE}/dispatches', json=body)

    assert conflict.status_code == 409, conflict.text
    detail = conflict.json()['detail']
    assert 'earlier digest' in detail
    assert 'rerun the original registration inputs' not in detail
    assert 'vigil assess fetch dispatches/acme-legacy/prompt-packet' in detail
    assert 'vigil assess agent close acme-legacy --status failed' in detail
    assert 'vigil assess agent continue acme-legacy' in detail
