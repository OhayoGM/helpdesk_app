<?php

namespace App\Http\Controllers;

use App\Models\Ticket;
use App\Models\Comment;
use App\Models\AuditLog;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Storage;

class CommentController extends Controller
{
    public function store(Request $request, Ticket $ticket)
    {
        /** @var \App\Models\User $user */
        $user = Auth::user();

        // 1. Use dynamic permissions instead of hardcoded roles!
        $isCreator = $ticket->user_id === $user->id;
        $isAssignee = $ticket->assigned_to === $user->id;
        $hasGlobalAccess = $user->can('view_any_ticket'); // Super Admins automatically pass this
        $isCollaborator = $ticket->collaborators->contains($user->id);

        // 2. The Bouncer
        if (!$isCreator && !$isAssignee && !$hasGlobalAccess && !$isCollaborator) {
            abort(403, 'You are strictly viewing this ticket in Read-Only mode. Please claim the ticket before leaving a comment.');
        }

        // 3. Prevent comments if the ticket is permanently Closed, unless they have global access
        if ($ticket->status === 'Closed' && !$hasGlobalAccess) {
            return back()->withErrors(['error' => 'This ticket is closed. Further comments are disabled.']);
        }

        $request->validate([
            'content' => 'required|string',
            'attachment' => 'nullable|file|mimes:jpg,jpeg,png,pdf,doc,docx|max:2048',
            'is_internal' => 'nullable|boolean'
        ]);

        // 4. Handle the file attachment securely
        $path = null;
        if ($request->hasFile('attachment')) {
            $path = $request->file('attachment')->store('comments', 'local');
        }

        // 5. Handle the Internal Note flag securely
        $isInternal = false;
        if ($user->can('reply_to_ticket')) {
            $isInternal = $request->has('is_internal');
        }

        // 6. Save the comment securely
        $ticket->comments()->create([
            'content' => $request->input('content'),
            'user_id' => $user->id,
            'attachment_path' => $path,
            'is_internal' => $isInternal,
        ]);

        // 7. THE PING-PONG AUTOMATION
        $oldStatus = $ticket->status;
        $newStatus = $oldStatus;

        if (!$isInternal && !is_null($ticket->assigned_to)) {
            if ($user->can('reply_to_ticket') && $user->id !== $ticket->user_id) {
                $newStatus = 'Pending Customer';
            } else {
                $newStatus = 'Pending Technician';
            }
        }

        if ($oldStatus !== $newStatus) {
            $ticket->update(['status' => $newStatus]);

            AuditLog::create([
                'user_id' => $user->id,
                'action' => 'Updated Status (Auto)',
                'target_type' => 'Ticket',
                'target_id' => $ticket->id,
                'old_value' => $oldStatus,
                'new_value' => $newStatus,
            ]);
        }

        AuditLog::create([
            'user_id' => $user->id,
            'action' => $isInternal ? 'Added Internal Note' : 'Added Public Reply',
            'target_type' => 'Ticket',
            'target_id' => $ticket->id,
            'new_value' => $path ? 'Included attachment' : 'Text only',
        ]);

        return back()->with('success', $isInternal ? 'Internal note added.' : 'Reply sent successfully.');
    }

    // NEW METHOD: Securely download comment attachments
    public function downloadAttachment(Ticket $ticket, Comment $comment)
    {
        /** @var \App\Models\User $user */
        $user = Auth::user();

        $isCreator = $ticket->user_id === $user->id;
        $isAssignee = $ticket->assigned_to === $user->id;
        $hasGlobalAccess = $user->can('view_any_ticket');
        $isCollaborator = $ticket->collaborators->contains($user->id);

        if (!$isCreator && !$isAssignee && !$hasGlobalAccess && !$isCollaborator) {
            abort(403, 'You do not have permission to view this attachment.');
        }

        if ($comment->ticket_id !== $ticket->id || empty($comment->attachment_path)) {
            abort(404, 'Attachment not found.');
        }

        $localDisk = Storage::disk('local');

        if (!$localDisk->exists($comment->attachment_path)) {
            abort(404, 'File not found on the server.');
        }

        return $localDisk->response($comment->attachment_path);
    }
}
