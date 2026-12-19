-- dataforge: its headers (include/dataforge), nothing to compile. The libraries some of its headers include (zlib,
-- bzip2, lz4, liblzma, zstd, ICU, numetron) are not dependencies of the recipe: a consumer that includes those headers adds
-- them to its own project. The same file in recipe/windows, recipe/linux, recipe/android and recipe/apple: keep them
-- identical.
function build(slice, options, deps)
    local p = slice.prefix
    otok.copy(slice.source .. "/include/dataforge", p .. "/include/dataforge")
    return { libraries = {}, headers = p .. "/include" }
end
