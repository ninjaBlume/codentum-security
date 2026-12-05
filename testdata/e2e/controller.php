<?php
$tenant = $request->input('tenant_id');
DB::select("SELECT * FROM users WHERE id = $id");
DB::select('SELECT * FROM users WHERE id = ?', [$id]);
