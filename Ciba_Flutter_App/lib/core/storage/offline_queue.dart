// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

import 'package:sqflite/sqflite.dart';
import 'package:path_provider/path_provider.dart';

/// SQLite-backed offline decision queue.
///
/// Phase 3 spec: When the device is offline, signed decisions are queued
/// locally and batch-synced when connectivity returns.
class OfflineQueue {
  Database? _db;

  Future<void> init() async {
    final dir = await getApplicationDocumentsDirectory();
    final dbPath = '${dir.path}/aegis_offline.db';
    _db = await openDatabase(
      dbPath,
      version: 2,
      onCreate: (db, version) async {
        await db.execute('''
          CREATE TABLE offline_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hold_ref TEXT NOT NULL,
            decision TEXT NOT NULL,
            decision_nonce TEXT NOT NULL,
            gateway_timestamp TEXT NOT NULL,
            hold_payload_hash TEXT NOT NULL,
            payload_hash TEXT,
            signature_ed25519 TEXT NOT NULL,
            pqc_sig_alg TEXT,
            signature_ml_dsa87 TEXT,
            signature_ml_dsa65 TEXT,
            signature_slh_dsa TEXT,
            slh_dsa_alg TEXT,
            require_step_up_pqc INTEGER DEFAULT 0,
            ed25519_pub TEXT NOT NULL,
            attestation_token TEXT,
            queued_at TEXT NOT NULL
          )
        ''');
      },
      onUpgrade: (db, oldVersion, newVersion) async {
        if (oldVersion < 2) {
          await db.execute('ALTER TABLE offline_decisions ADD COLUMN payload_hash TEXT');
          await db.execute('ALTER TABLE offline_decisions ADD COLUMN pqc_sig_alg TEXT');
          await db.execute('ALTER TABLE offline_decisions ADD COLUMN signature_ml_dsa87 TEXT');
          await db.execute('ALTER TABLE offline_decisions ADD COLUMN signature_slh_dsa TEXT');
          await db.execute('ALTER TABLE offline_decisions ADD COLUMN slh_dsa_alg TEXT');
          await db.execute('ALTER TABLE offline_decisions ADD COLUMN require_step_up_pqc INTEGER DEFAULT 0');
        }
      },
    );
  }

  /// Queue a signed decision for later batch sync.
  Future<void> enqueue(Map<String, dynamic> decision) async {
    if (_db == null) await init();
    final row = Map<String, dynamic>.from(decision);
    if (row['require_step_up_pqc'] is bool) {
      row['require_step_up_pqc'] = (row['require_step_up_pqc'] as bool) ? 1 : 0;
    }
    row['queued_at'] = DateTime.now().toUtc().toIso8601String();
    await _db!.insert('offline_decisions', row);
  }

  /// Retrieve all queued decisions for batch sync.
  Future<List<Map<String, dynamic>>> getAll() async {
    if (_db == null) await init();
    final rows = await _db!.query('offline_decisions', orderBy: 'queued_at ASC');
    return rows.map((r) {
      final copy = Map<String, dynamic>.from(r);
      if (copy['require_step_up_pqc'] is int) {
        copy['require_step_up_pqc'] = copy['require_step_up_pqc'] == 1;
      }
      return copy;
    }).toList();
  }

  /// Clear all queued decisions after successful sync.
  Future<void> clearAll() async {
    if (_db == null) await init();
    await _db!.delete('offline_decisions');
  }

  /// Remove specific decisions by IDs after partial sync.
  Future<void> removeByIds(List<int> ids) async {
    if (_db == null) await init();
    final placeholders = ids.map((_) => '?').join(',');
    await _db!.delete(
      'offline_decisions',
      where: 'id IN ($placeholders)',
      whereArgs: ids,
    );
  }

  Future<int> get count async {
    if (_db == null) await init();
    final result = await _db!.rawQuery('SELECT COUNT(*) as c FROM offline_decisions');
    return Sqflite.firstIntValue(result) ?? 0;
  }
}
