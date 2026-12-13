-- Run once in Supabase SQL Editor. The upload code writes these two columns,
-- but schema.sql never created them, so every photo record insert failed.
alter table public.property_images add column if not exists display_order integer not null default 0;
alter table public.property_images add column if not exists uploaded_by uuid references public.profiles(id);
create index if not exists property_images_order on public.property_images(property_id, display_order);
