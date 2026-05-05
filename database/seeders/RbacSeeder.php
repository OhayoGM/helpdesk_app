<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;
use Spatie\Permission\Models\Role;
use Spatie\Permission\Models\Permission;
use App\Models\User;
use Illuminate\Support\Facades\Hash;
use Spatie\Permission\PermissionRegistrar;

class RbacSeeder extends Seeder
{
    public function run(): void
    {
        // Reset cached roles and permissions
        app()[PermissionRegistrar::class]->forgetCachedPermissions();

        // 1. Define the Comprehensive Permissions Dictionary
        $permissions = [
            // Tickets
            ['name' => 'view_unassigned_tickets', 'description' => 'Can view the queue of tickets not yet assigned.'],
            ['name' => 'view_any_ticket', 'description' => 'Can view tickets assigned to other agents.'],
            ['name' => 'update_ticket_details', 'description' => 'Can modify ticket properties (Category, Priority, Status).'],
            ['name' => 'assign_ticket', 'description' => 'Can assign or re-assign tickets to agents.'],
            ['name' => 'reply_to_ticket', 'description' => 'Can post comments and reply to users on tickets.'],
            ['name' => 'add_collaborator', 'description' => 'Can invite other agents to collaborate on tickets.'],
            ['name' => 'delete_ticket', 'description' => 'Can soft-delete or permanently delete tickets.'],
            ['name' => 'create_tickets_on_behalf', 'description' => 'Can create tickets on behalf of other existing or new users.'],

            // Users & Access
            ['name' => 'view_users', 'description' => 'Can view the user directory.'],
            ['name' => 'create_users', 'description' => 'Can provision new users.'],
            ['name' => 'edit_users', 'description' => 'Can modify user details and suspend accounts.'],
            ['name' => 'delete_users', 'description' => 'Can permanently delete users from the system.'],
            ['name' => 'manage_roles', 'description' => 'Can create custom roles and assign system permissions.'],

            // Knowledge Base
            ['name' => 'create_kb_articles', 'description' => 'Can write new knowledge base articles.'],
            ['name' => 'edit_kb_articles', 'description' => 'Can modify existing knowledge base articles.'],
            ['name' => 'publish_kb_articles', 'description' => 'Can toggle the public visibility of articles.'],
            ['name' => 'delete_kb_articles', 'description' => 'Can permanently delete knowledge base articles.'],

            // System & Tools
            ['name' => 'manage_global_macros', 'description' => 'Can create and edit global canned responses.'],
            ['name' => 'view_audit_logs', 'description' => 'Can view the system-wide audit trail.'],
            ['name' => 'manage_system_settings', 'description' => 'Can alter core application settings and SLA timers.'],
        ];

        // 2. Insert Permissions into the database
        foreach ($permissions as $perm) {
            Permission::firstOrCreate(
                ['name' => $perm['name']],
                ['description' => $perm['description']]
            );
        }

        // 3. Create the strictly required Super Admin Role
        $superAdminRole = Role::firstOrCreate(['name' => 'super-admin']);

        // Give the Super Admin every permission that exists
        $superAdminRole->syncPermissions(Permission::all());

        // 4. Provision the default System Administrator User
        $admin = User::firstOrCreate(
            ['email' => 'admin@helpdesk.com'],
            [
                'name' => 'System Administrator',
                'password' => Hash::make('password'),
                'is_active' => true,
            ]
        );

        // Assign the role
        $admin->assignRole($superAdminRole);
    }
}
