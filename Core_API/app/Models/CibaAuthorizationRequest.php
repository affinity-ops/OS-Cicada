<?php
/**
 * © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
 * SPDX-License-Identifier: Apache-2.0
 */
namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

class CibaAuthorizationRequest extends Model
{
    use HasFactory;

    protected $table = 'ciba_authorization_requests';
    protected $primaryKey = 'trace_id';
    public $incrementing = false;
    protected $keyType = 'string';

    protected $fillable = [
        'id',
        'trace_id',
        'agent_id',
        'tenant_id',
        'agent_name',
        'action_summary',
        'target_url',
        'payload_preview',
        'hold_payload_hash',
        'signature_ed25519',
        'ed25519_pub',
        'risk_score',
        'risk_reason',
        'status',
        'expires_at',
        'responded_by',
        'responded_at',
    ];

    protected $casts = [
        'expires_at'   => 'datetime',
        'responded_at' => 'datetime',
    ];
}
