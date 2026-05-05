<?php

namespace App\Policies;

use App\Models\Ticket;
use App\Models\User;

class TicketPolicy
{
    // Who can view a specific ticket?
    public function view(User $user, Ticket $ticket): bool
    {
        // Allow access if they are involved in the ticket, have global access,
        // OR if the ticket is unassigned and they have permission to view the unassigned queue.
        return $user->id === $ticket->user_id
            || $user->id === $ticket->assigned_to
            || $ticket->collaborators->contains($user->id)
            || $user->can('view_any_ticket')
            || (is_null($ticket->assigned_to) && $user->can('view_unassigned_tickets'));
    }

    // Who can update a ticket's status/priority?
    public function update(User $user, Ticket $ticket): bool
    {
        return $user->can('update_ticket_details');
    }

    // Who can completely delete a ticket?
    public function delete(User $user, Ticket $ticket): bool
    {
        return $user->can('delete_ticket');
    }

    // Custom Method: Who can claim an unassigned ticket?
    // Custom Method: Who can claim an unassigned ticket?
    public function claim(User $user, Ticket $ticket): bool
    {
        // Anyone who can reply to tickets OR assign tickets can claim an unassigned ticket.
        return ($user->can('assign_ticket') || $user->can('reply_to_ticket')) && is_null($ticket->assigned_to);
    }
}
