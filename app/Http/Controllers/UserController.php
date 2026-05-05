<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rule;
use Spatie\Permission\Models\Role;
use Spatie\Permission\Models\Permission;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;

class UserController extends Controller
{
    public function index(Request $request)
    {
        // Implicit Read Access: If they can do ANYTHING to users, let them see the directory.
        if (!Auth::user()->can('view_users') &&
            !Auth::user()->can('create_users') &&
            !Auth::user()->can('edit_users') &&
            !Auth::user()->can('delete_users')) {
            abort(403, 'You do not have permission to view the user directory.');
        }

        $query = User::with(['roles', 'permissions']);

        if ($request->filled('search')) {
            $search = $request->search;
            $query->where(function ($q) use ($search) {
                $q->where('name', 'like', "%{$search}%")
                    ->orWhere('email', 'like', "%{$search}%");
            });
        }

        $users = $query->paginate(15)->withQueryString();

        // Fetch all roles EXCEPT the exclusive super-admin role
        $roles = Role::where('name', '!=', 'super-admin')->orderBy('id')->get();
        $permissions = Permission::orderBy('name')->get();

        return view('users.index', compact('users', 'roles', 'permissions'));
    }

    public function store(Request $request)
    {
        Gate::authorize('create_users');

        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|string|email|max:255|unique:users',
            'password' => 'required|string|min:8',
            'role' => 'required|exists:roles,name',
            'permissions' => 'nullable|array',
            'permissions.*' => 'exists:permissions,name',
        ]);

        // Prevent standard users from assigning the 'super-admin' role
        if ($validated['role'] === 'super-admin' && !Auth::user()->hasRole('super-admin')) {
            abort(403, 'Only existing Super Admins can promote someone to Super Admin.');
        }

        $user = User::create([
            'name' => $validated['name'],
            'email' => $validated['email'],
            'password' => Hash::make($validated['password']),
            'is_active' => true,
        ]);

        $user->assignRole($validated['role']);

        if (!empty($validated['permissions'])) {
            $user->syncPermissions($validated['permissions']);
        }

        \App\Models\AuditLog::create([
            'user_id' => Auth::id(),
            'action' => 'Created User',
            'target_type' => 'User',
            'target_id' => $user->id,
            'new_value' => "Created {$user->name} with role {$validated['role']}",
        ]);

        return back()->with('success', 'User created successfully.');
    }

    public function update(Request $request, User $user)
    {
        Gate::authorize('edit_users');

        // Absolute Protection: Only the account owner or another super-admin can modify a super-admin
        if ($user->hasRole('super-admin') && !Auth::user()->hasRole('super-admin')) {
            abort(403, 'You do not have clearance to modify a Super Admin account.');
        }

        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => ['required', 'string', 'email', 'max:255', Rule::unique('users')->ignore($user->id)],
            'role' => 'required|exists:roles,name',
            'is_active' => 'boolean',
            'permissions' => 'nullable|array',
            'permissions.*' => 'exists:permissions,name',
        ]);

        // Prevent users from granting someone else 'super-admin' if they aren't one
        if ($validated['role'] === 'super-admin' && !Auth::user()->hasRole('super-admin')) {
            abort(403, 'Only existing Super Admins can promote someone to Super Admin.');
        }

        $user->update([
            'name' => $validated['name'],
            'email' => $validated['email'],
            'is_active' => $request->has('is_active'),
        ]);

        if ($request->filled('password')) {
            $request->validate(['password' => 'min:8']);
            $user->update(['password' => Hash::make($request->password)]);
        }

        $user->syncRoles([$validated['role']]);
        $user->syncPermissions($validated['permissions'] ?? []);

        \App\Models\AuditLog::create([
            'user_id' => Auth::id(),
            'action' => 'Updated User',
            'target_type' => 'User',
            'target_id' => $user->id,
            'new_value' => "Updated {$user->name} (Role: {$validated['role']})",
        ]);

        return back()->with('success', 'User updated successfully.');
    }

    public function destroy(User $user)
    {
        Gate::authorize('delete_users');

        if ($user->id === Auth::id() || $user->hasRole('super-admin')) {
            return back()->withErrors(['error' => 'You cannot delete yourself or a Super Admin.']);
        }

        \App\Models\AuditLog::create([
            'user_id' => Auth::id(),
            'action' => 'Deleted User',
            'target_type' => 'User',
            'target_id' => $user->id,
            'old_value' => $user->email,
        ]);

        $user->delete();

        return back()->with('success', 'User deleted successfully.');
    }
}
