-- Schema version 6: a backup set is a full set or a differential against its full.
alter table backup_set drop constraint backup_set_label_check;
alter table backup_set add constraint backup_set_label_check check (label ~ '^[0-9]{8}-[0-9]{6}F(_[0-9]{8}-[0-9]{6}D)?$');
